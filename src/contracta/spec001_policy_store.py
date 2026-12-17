"""SQLite-backed durable policy sequence state for SPEC-001.

This adapter provides transactional compare-and-set and SQLite durability
settings. It is not rollback-resistant against an attacker who can replace or
restore the database file, its directory, or its backups.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import os
import re
import sqlite3
from pathlib import Path


class PolicyStateError(RuntimeError):
    """Policy state is corrupt, unavailable, or violates its invariants."""


class SQLitePolicyStateStore:
    """Persist one monotonic sequence per policy ID and pinned root identity.

    The root fingerprint is bound to the row. A root change for an existing
    policy ID is accepted only through the authenticated root-transition
    protocol, which preserves the policy sequence and increments root epoch.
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

    _ROOT_SCHEMA = """
    CREATE TABLE IF NOT EXISTS policy_root_state (
        policy_id TEXT PRIMARY KEY,
        root_epoch INTEGER NOT NULL CHECK(root_epoch >= 0),
        last_transition_digest TEXT,
        FOREIGN KEY(policy_id) REFERENCES policy_state(policy_id)
    )
    """
    _HISTORY_SCHEMA = """
    CREATE TABLE IF NOT EXISTS policy_root_history (
        policy_id TEXT NOT NULL,
        root_epoch INTEGER NOT NULL CHECK(root_epoch >= 1),
        previous_root_fingerprint_sha256 TEXT NOT NULL,
        next_root_fingerprint_sha256 TEXT NOT NULL,
        next_root_public_key_hex TEXT NOT NULL,
        policy_sequence INTEGER NOT NULL CHECK(policy_sequence >= 1),
        mode TEXT NOT NULL CHECK(mode IN ('ROTATE', 'RECOVER')),
        transition_digest_sha256 TEXT NOT NULL,
        PRIMARY KEY(policy_id, root_epoch),
        FOREIGN KEY(policy_id) REFERENCES policy_state(policy_id)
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
                connection.execute(self._ROOT_SCHEMA)
                connection.execute(self._HISTORY_SCHEMA)
                self._check_schema(connection)
                connection.execute(
                    """INSERT OR IGNORE INTO policy_root_state
                       (policy_id, root_epoch, last_transition_digest)
                       SELECT policy_id, 0, NULL FROM policy_state"""
                )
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
        root_columns = connection.execute("PRAGMA table_info(policy_root_state)").fetchall()
        observed_root = [(row[1], row[2].upper(), row[5]) for row in root_columns]
        if observed_root != [
            ("policy_id", "TEXT", 1),
            ("root_epoch", "INTEGER", 0),
            ("last_transition_digest", "TEXT", 0),
        ]:
            raise PolicyStateError("policy root state schema mismatch")
        history_columns = connection.execute("PRAGMA table_info(policy_root_history)").fetchall()
        observed_history = [(row[1], row[2].upper(), row[5]) for row in history_columns]
        if observed_history != [
            ("policy_id", "TEXT", 1),
            ("root_epoch", "INTEGER", 2),
            ("previous_root_fingerprint_sha256", "TEXT", 0),
            ("next_root_fingerprint_sha256", "TEXT", 0),
            ("next_root_public_key_hex", "TEXT", 0),
            ("policy_sequence", "INTEGER", 0),
            ("mode", "TEXT", 0),
            ("transition_digest_sha256", "TEXT", 0),
        ]:
            raise PolicyStateError("policy root history schema mismatch")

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
                    connection.execute(
                        """INSERT INTO policy_root_state
                           (policy_id, root_epoch, last_transition_digest)
                           VALUES (?, 0, NULL)""",
                        (policy_id,),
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


    def read_root_state(self, policy_id: str) -> tuple[int, str | None] | None:
        """Return monotonic root epoch and last transition digest."""
        if not self._valid_policy_id(policy_id):
            raise ValueError("invalid policy identifier")
        try:
            with closing(self._connect()) as connection:
                self._check_schema(connection)
                row = connection.execute(
                    """SELECT root_epoch, last_transition_digest
                       FROM policy_root_state WHERE policy_id = ?""",
                    (policy_id,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise PolicyStateError("cannot read policy root state") from exc
        if row is None:
            return None
        epoch, digest = row
        if type(epoch) is not int or epoch < 0:
            raise PolicyStateError("invalid stored root epoch")
        if digest is not None and not self._valid_digest(digest):
            raise PolicyStateError("invalid stored root transition digest")
        return epoch, digest

    def commit_root_transition(
        self,
        *,
        policy_id: str,
        expected_sequence: int,
        expected_root_fingerprint: str,
        expected_root_epoch: int,
        next_root_fingerprint: str,
        next_root_public_key_hex: str,
        next_root_epoch: int,
        transition_digest: str,
        mode: str,
    ) -> bool:
        """Atomically append a verified transition without changing policy sequence."""
        if (
            not self._valid_policy_id(policy_id)
            or type(expected_sequence) is not int or expected_sequence < 1
            or type(expected_root_epoch) is not int or expected_root_epoch < 0
            or type(next_root_epoch) is not int or next_root_epoch != expected_root_epoch + 1
            or not self._valid_digest(expected_root_fingerprint)
            or not self._valid_digest(next_root_fingerprint)
            or type(next_root_public_key_hex) is not str
            or not re.fullmatch(r"[0-9a-fA-F]{64}", next_root_public_key_hex)
            or hashlib.sha256(bytes.fromhex(next_root_public_key_hex)).hexdigest() != next_root_fingerprint
            or expected_root_fingerprint == next_root_fingerprint
            or not self._valid_digest(transition_digest)
            or mode not in ("ROTATE", "RECOVER")
        ):
            return False
        try:
            with closing(self._connect()) as connection:
                self._check_schema(connection)
                connection.execute("BEGIN IMMEDIATE")
                state = connection.execute(
                    """SELECT root_fingerprint_sha256, sequence
                       FROM policy_state WHERE policy_id = ?""",
                    (policy_id,),
                ).fetchone()
                root_state = connection.execute(
                    """SELECT root_epoch FROM policy_root_state
                       WHERE policy_id = ?""",
                    (policy_id,),
                ).fetchone()
                if (
                    state is None or root_state is None
                    or state[0] != expected_root_fingerprint
                    or state[1] != expected_sequence
                    or root_state[0] != expected_root_epoch
                ):
                    connection.execute("ROLLBACK")
                    return False
                connection.execute(
                    """INSERT INTO policy_root_history
                       (policy_id, root_epoch, previous_root_fingerprint_sha256,
                        next_root_fingerprint_sha256, next_root_public_key_hex,
                        policy_sequence, mode, transition_digest_sha256)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (policy_id, next_root_epoch, expected_root_fingerprint,
                     next_root_fingerprint, next_root_public_key_hex.lower(),
                     expected_sequence, mode, transition_digest),
                )
                changed_policy = connection.execute(
                    """UPDATE policy_state SET root_fingerprint_sha256 = ?
                       WHERE policy_id = ? AND root_fingerprint_sha256 = ?
                         AND sequence = ?""",
                    (next_root_fingerprint, policy_id,
                     expected_root_fingerprint, expected_sequence),
                ).rowcount
                changed_root = connection.execute(
                    """UPDATE policy_root_state
                       SET root_epoch = ?, last_transition_digest = ?
                       WHERE policy_id = ? AND root_epoch = ?""",
                    (next_root_epoch, transition_digest, policy_id,
                     expected_root_epoch),
                ).rowcount
                if changed_policy != 1 or changed_root != 1:
                    connection.execute("ROLLBACK")
                    return False
                connection.execute("COMMIT")
                return True
        except sqlite3.Error as exc:
            raise PolicyStateError("atomic root transition commit failed") from exc

    def read_root_history(self, policy_id: str) -> tuple[tuple[object, ...], ...]:
        """Return the append-only transition history in epoch order."""
        if not self._valid_policy_id(policy_id):
            raise ValueError("invalid policy identifier")
        try:
            with closing(self._connect()) as connection:
                self._check_schema(connection)
                rows = connection.execute(
                    """SELECT root_epoch, previous_root_fingerprint_sha256,
                              next_root_fingerprint_sha256, next_root_public_key_hex,
                              policy_sequence, mode, transition_digest_sha256
                       FROM policy_root_history WHERE policy_id = ?
                       ORDER BY root_epoch""",
                    (policy_id,),
                ).fetchall()
        except sqlite3.Error as exc:
            raise PolicyStateError("cannot read policy root history") from exc
        return tuple(tuple(row) for row in rows)


    def read_current_root_public_key(self, policy_id: str) -> str | None:
        """Recover the latest successor key after a committed rotation.

        For epoch zero the original root public key remains an out-of-band pin.
        """
        state = self.read_state(policy_id)
        root_state = self.read_root_state(policy_id)
        if state is None or root_state is None:
            return None
        epoch, _digest = root_state
        if epoch == 0:
            return None
        try:
            with closing(self._connect()) as connection:
                self._check_schema(connection)
                row = connection.execute(
                    """SELECT next_root_public_key_hex
                       FROM policy_root_history
                       WHERE policy_id = ? AND root_epoch = ?""",
                    (policy_id, epoch),
                ).fetchone()
        except sqlite3.Error as exc:
            raise PolicyStateError("cannot recover current root public key") from exc
        if row is None:
            raise PolicyStateError("root history is missing current epoch")
        public_hex = row[0]
        if (
            type(public_hex) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", public_hex)
            or hashlib.sha256(bytes.fromhex(public_hex)).hexdigest() != state[0]
        ):
            raise PolicyStateError("root history key does not match durable root pin")
        return public_hex
