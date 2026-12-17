"""SQLite-backed durable policy sequence state for SPEC-001.

This adapter provides transactional compare-and-set and SQLite durability
settings. It is not rollback-resistant against an attacker who can replace or
restore the database file, its directory, or its backups.
"""
from __future__ import annotations

from contextlib import closing
import os
import re
import sqlite3
from pathlib import Path


class PolicyStateError(RuntimeError):
    """Policy state is corrupt, unavailable, or violates its invariants."""


class SQLitePolicyStateStore:
    """Persist one monotonic sequence per policy ID and pinned root identity.

    The root fingerprint is bound to the row. A root change for an existing
    policy ID fails closed and requires an explicit, separately reviewed
    migration; it does not silently reset the sequence.
    """

    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS policy_state (
        policy_id TEXT PRIMARY KEY,
        root_fingerprint_sha256 TEXT NOT NULL,
        sequence INTEGER NOT NULL CHECK(sequence >= 1),
        policy_digest_sha256 TEXT NOT NULL,
        CHECK(length(root_fingerprint_sha256) = 64),
        CHECK(length(policy_digest_sha256) = 64)
    )
    """

    def __init__(self, database_path: str | os.PathLike[str]) -> None:
        raw = os.fspath(database_path)
        if type(raw) is not str or not raw or raw == ":memory:":
            raise ValueError("a persistent filesystem database path is required")
        self.path = Path(raw)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with closing(self._connect()) as connection:
                connection.execute(self._SCHEMA)
                self._check_schema(connection)
                connection.execute("PRAGMA wal_checkpoint(FULL)")
            if os.name == "posix":
                os.chmod(self.path, 0o600)
        except sqlite3.Error as exc:
            raise PolicyStateError("cannot initialize policy state database") from exc

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path, timeout=10.0, isolation_level=None
        )
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @staticmethod
    def _check_schema(connection: sqlite3.Connection) -> None:
        columns = connection.execute("PRAGMA table_info(policy_state)").fetchall()
        observed = [(row[1], row[2].upper(), row[5]) for row in columns]
        expected = [
            ("policy_id", "TEXT", 1),
            ("root_fingerprint_sha256", "TEXT", 0),
            ("sequence", "INTEGER", 0),
            ("policy_digest_sha256", "TEXT", 0),
        ]
        if observed != expected:
            raise PolicyStateError("policy state schema mismatch")
        integrity = connection.execute("PRAGMA quick_check").fetchone()
        if integrity != ("ok",):
            raise PolicyStateError("policy state database integrity check failed")

    @staticmethod
    def _valid_digest(value: object) -> bool:
        return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    @staticmethod
    def _valid_policy_id(value: object) -> bool:
        return type(value) is str and re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_.-]{0,63}", value
        ) is not None

    def persist_sequence(
        self,
        previous_sequence: int | None,
        accepted_sequence: int,
        policy_id: str,
        root_fingerprint_sha256: str,
        policy_digest_sha256: str,
    ) -> bool:
        """Atomically compare-and-set the sequence and bind policy/root/digest.

        Returns False for stale/concurrent state. Storage errors raise
        PolicyStateError; the authorization boundary converts these to ABSTAIN.
        """
        if previous_sequence is not None and (
            type(previous_sequence) is not int or previous_sequence < 0
        ):
            return False
        if type(accepted_sequence) is not int or accepted_sequence < 1:
            return False
        if previous_sequence is not None and accepted_sequence <= previous_sequence:
            return False
        if not self._valid_policy_id(policy_id):
            return False
        if not self._valid_digest(root_fingerprint_sha256):
            return False
        if not self._valid_digest(policy_digest_sha256):
            return False

        try:
            with closing(self._connect()) as connection:
                self._check_schema(connection)
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    """SELECT root_fingerprint_sha256, sequence
                       FROM policy_state WHERE policy_id = ?""",
                    (policy_id,),
                ).fetchone()

                if previous_sequence is None:
                    if row is not None:
                        connection.execute("ROLLBACK")
                        return False
                    connection.execute(
                        """INSERT INTO policy_state
                           (policy_id, root_fingerprint_sha256, sequence,
                            policy_digest_sha256)
                           VALUES (?, ?, ?, ?)""",
                        (policy_id, root_fingerprint_sha256,
                         accepted_sequence, policy_digest_sha256),
                    )
                else:
                    if row is None:
                        connection.execute("ROLLBACK")
                        return False
                    stored_root, stored_sequence = row
                    if (
                        stored_root != root_fingerprint_sha256
                        or type(stored_sequence) is not int
                        or stored_sequence != previous_sequence
                    ):
                        connection.execute("ROLLBACK")
                        return False
                    changed = connection.execute(
                        """UPDATE policy_state
                           SET sequence = ?, policy_digest_sha256 = ?
                           WHERE policy_id = ?
                             AND root_fingerprint_sha256 = ?
                             AND sequence = ?""",
                        (accepted_sequence, policy_digest_sha256, policy_id,
                         root_fingerprint_sha256, previous_sequence),
                    ).rowcount
                    if changed != 1:
                        connection.execute("ROLLBACK")
                        return False
                connection.execute("COMMIT")
                return True
        except sqlite3.Error as exc:
            raise PolicyStateError("atomic policy state update failed") from exc

    def read_state(self, policy_id: str) -> tuple[str, int, str] | None:
        """Read the stored root fingerprint, sequence and policy digest."""
        if not self._valid_policy_id(policy_id):
            raise ValueError("invalid policy identifier")
        try:
            with closing(self._connect()) as connection:
                self._check_schema(connection)
                row = connection.execute(
                    """SELECT root_fingerprint_sha256, sequence,
                              policy_digest_sha256
                       FROM policy_state WHERE policy_id = ?""",
                    (policy_id,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise PolicyStateError("cannot read policy state database") from exc
        if row is None:
            return None
        root_fingerprint, sequence, digest = row
        if (
            not self._valid_digest(root_fingerprint)
            or type(sequence) is not int or sequence < 1
            or not self._valid_digest(digest)
        ):
            raise PolicyStateError("stored policy state violates schema invariants")
        return root_fingerprint, sequence, digest
