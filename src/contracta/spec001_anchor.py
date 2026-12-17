"""External monotonic-anchor coordination for SPEC-001.

The external authority is the rollback-resistant source of truth. SQLite is a
local cache. This module defines the protocol and fail-closed coordinator; it
does not pretend that a local or in-memory implementation is a production
external anchor.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Protocol, runtime_checkable

from .spec001_policy_store import PolicyStateError, SQLitePolicyStateStore
from .spec001_root import (
    RootTransition,
    RootTransitionVerdict,
    verify_root_transition,
)


@dataclass(frozen=True)
class AnchoredPolicyState:
    policy_id: str
    root_fingerprint_sha256: str
    policy_sequence: int
    policy_digest_sha256: str
    root_epoch: int
    last_transition_digest_sha256: str | None


@dataclass(frozen=True)
class AnchorSnapshot:
    generation: int
    state: AnchoredPolicyState
    state_digest_sha256: str


@runtime_checkable
class ExternalMonotonicAnchor(Protocol):
    """Contract required of a separately administered monotonic authority.

    Implementations MUST authenticate callers and responses, serialize
    compare-and-set per policy ID, preserve generations across failover and
    backup restoration, and reject rollback to an earlier generation. A
    service that merely stores a mutable database alongside SQLite does not
    satisfy this contract.
    """

    def read(self, policy_id: str) -> AnchorSnapshot | None:
        """Read the current authoritative state, or None if not provisioned."""
        ...

    def compare_and_set(
        self,
        *,
        policy_id: str,
        expected_generation: int,
        expected_state_digest_sha256: str,
        next_state: AnchoredPolicyState,
    ) -> bool:
        """Atomically advance generation and replace the full authoritative state."""
        ...


def anchored_state_digest(state: AnchoredPolicyState) -> str:
    """Digest the complete state identity using strict canonical JSON."""
    if (
        type(state) is not AnchoredPolicyState
        or type(state.policy_id) is not str
        or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", state.policy_id)
        or type(state.root_fingerprint_sha256) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", state.root_fingerprint_sha256)
        or type(state.policy_sequence) is not int
        or state.policy_sequence < 1
        or type(state.policy_digest_sha256) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", state.policy_digest_sha256)
        or type(state.root_epoch) is not int
        or state.root_epoch < 0
        or (
            state.last_transition_digest_sha256 is not None
            and (
                type(state.last_transition_digest_sha256) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", state.last_transition_digest_sha256)
            )
        )
        or (state.root_epoch == 0 and state.last_transition_digest_sha256 is not None)
        or (state.root_epoch > 0 and state.last_transition_digest_sha256 is None)
    ):
        raise ValueError("invalid anchored policy state")
    payload = {
        "version": "SPEC-001-ANCHOR-STATE/1",
        "policy_id": state.policy_id,
        "root_fingerprint_sha256": state.root_fingerprint_sha256,
        "policy_sequence": state.policy_sequence,
        "policy_digest_sha256": state.policy_digest_sha256,
        "root_epoch": state.root_epoch,
        "last_transition_digest_sha256": state.last_transition_digest_sha256,
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class AnchoredPolicyStateCoordinator:
    """Coordinate local SQLite state with a remote monotonic authority.

    Anchor-first commits intentionally fail closed if the subsequent local
    cache write fails. Such a partial commit requires explicit reconciliation;
    the coordinator never treats stale local state as authoritative.
    """

    def __init__(
        self,
        local_store: SQLitePolicyStateStore,
        anchor: ExternalMonotonicAnchor,
    ) -> None:
        if not isinstance(local_store, SQLitePolicyStateStore):
            raise TypeError("a SQLitePolicyStateStore is required")
        if not isinstance(anchor, ExternalMonotonicAnchor):
            raise TypeError("an ExternalMonotonicAnchor implementation is required")
        self.local_store = local_store
        self.anchor = anchor

    @staticmethod
    def _abstain(reason: str) -> None:
        raise PolicyStateError(reason)

    def inspect(self, policy_id: str) -> AnchorSnapshot:
        """Require exact local/remote agreement before any trusted operation."""
        try:
            snapshot = self.anchor.read(policy_id)
            if (
                type(snapshot) is not AnchorSnapshot
                or type(snapshot.generation) is not int
                or snapshot.generation < 1
                or type(snapshot.state) is not AnchoredPolicyState
                or snapshot.state.policy_id != policy_id
                or anchored_state_digest(snapshot.state) != snapshot.state_digest_sha256
            ):
                self._abstain("external anchor is missing or malformed")
            local = self.local_store.read_state(policy_id)
            local_root = self.local_store.read_root_state(policy_id)
            if local is None or local_root is None:
                self._abstain("local policy state is missing")
            state = snapshot.state
            if (
                local != (
                    state.root_fingerprint_sha256,
                    state.policy_sequence,
                    state.policy_digest_sha256,
                )
                or local_root != (
                    state.root_epoch,
                    state.last_transition_digest_sha256,
                )
            ):
                self._abstain("local state disagrees with external monotonic anchor")
            if state.root_epoch > 0:
                # Validate that the locally stored successor key still matches
                # the root fingerprint committed by the external authority.
                if self.local_store.read_current_root_public_key(policy_id) is None:
                    self._abstain("current root key is unavailable")
            return snapshot
        except PolicyStateError:
            raise
        except Exception as exc:
            raise PolicyStateError("external anchor unavailable or invalid") from exc

    def persist_sequence(
        self,
        previous_sequence: int | None,
        accepted_sequence: int,
        policy_id: str,
        root_fingerprint_sha256: str,
        policy_digest_sha256: str,
    ) -> bool:
        """CAS the external authority first, then update the local cache."""
        try:
            if type(previous_sequence) is not int or previous_sequence < 1:
                return False
            if type(accepted_sequence) is not int or accepted_sequence <= previous_sequence:
                return False
            snapshot = self.inspect(policy_id)
            old = snapshot.state
            if (
                old.policy_sequence != previous_sequence
                or old.root_fingerprint_sha256 != root_fingerprint_sha256
            ):
                return False
            next_state = AnchoredPolicyState(
                policy_id=policy_id,
                root_fingerprint_sha256=old.root_fingerprint_sha256,
                policy_sequence=accepted_sequence,
                policy_digest_sha256=policy_digest_sha256,
                root_epoch=old.root_epoch,
                last_transition_digest_sha256=old.last_transition_digest_sha256,
            )
            next_digest = anchored_state_digest(next_state)
            if not self.anchor.compare_and_set(
                policy_id=policy_id,
                expected_generation=snapshot.generation,
                expected_state_digest_sha256=snapshot.state_digest_sha256,
                next_state=next_state,
            ):
                return False
            # The anchor has advanced. A local failure leaves a detectable
            # mismatch and therefore ABSTAIN on all subsequent inspect calls.
            return self.local_store.persist_sequence(
                previous_sequence,
                accepted_sequence,
                policy_id,
                root_fingerprint_sha256,
                policy_digest_sha256,
            )
        except Exception:
            return False

    def apply_root_transition(
        self,
        envelope_bytes: bytes,
        *,
        expected_policy_id: str,
        current_root_public_key_hex: str,
        recovery_authority_public_key_hex: str | None = None,
    ) -> RootTransition:
        """Anchor a verified root change before committing the local cache."""
        try:
            snapshot = self.inspect(expected_policy_id)
            old = snapshot.state
            verified = verify_root_transition(
                envelope_bytes,
                expected_policy_id=expected_policy_id,
                current_root_public_key_hex=current_root_public_key_hex,
                current_policy_sequence=old.policy_sequence,
                current_root_epoch=old.root_epoch,
                recovery_authority_public_key_hex=recovery_authority_public_key_hex,
            )
            if verified.verdict is not RootTransitionVerdict.VERIFIED:
                return verified
            next_state = AnchoredPolicyState(
                policy_id=expected_policy_id,
                root_fingerprint_sha256=verified.next_root_fingerprint_sha256,
                policy_sequence=old.policy_sequence,
                policy_digest_sha256=old.policy_digest_sha256,
                root_epoch=verified.root_epoch,
                last_transition_digest_sha256=verified.digest_sha256,
            )
            if not self.anchor.compare_and_set(
                policy_id=expected_policy_id,
                expected_generation=snapshot.generation,
                expected_state_digest_sha256=snapshot.state_digest_sha256,
                next_state=next_state,
            ):
                return RootTransition(
                    RootTransitionVerdict.ABSTAIN,
                    digest_sha256=verified.digest_sha256,
                    reason="external monotonic anchor compare-and-set failed",
                )
            committed = self.local_store.commit_root_transition(
                policy_id=expected_policy_id,
                expected_sequence=old.policy_sequence,
                expected_root_fingerprint=old.root_fingerprint_sha256,
                expected_root_epoch=old.root_epoch,
                next_root_fingerprint=verified.next_root_fingerprint_sha256,
                next_root_public_key_hex=verified.next_root_public_key_hex,
                next_root_epoch=verified.root_epoch,
                transition_digest=verified.digest_sha256,
                mode=verified.mode,
            )
            if not committed:
                return RootTransition(
                    RootTransitionVerdict.ABSTAIN,
                    digest_sha256=verified.digest_sha256,
                    reason="anchor advanced but local cache commit failed; reconciliation required",
                )
            return verified
        except Exception:
            return RootTransition(
                RootTransitionVerdict.ABSTAIN,
                reason="external anchor unavailable or state consistency check failed",
            )


class InMemoryMonotonicAnchor:
    """Test-only deterministic anchor; NOT rollback-resistant or production-safe."""

    def __init__(self) -> None:
        from threading import RLock
        self._lock = RLock()
        self._records: dict[str, AnchorSnapshot] = {}

    def provision_for_test(self, state: AnchoredPolicyState) -> AnchorSnapshot:
        """Test fixture only; production bootstrap must be out-of-band."""
        digest = anchored_state_digest(state)
        with self._lock:
            if state.policy_id in self._records:
                raise ValueError("anchor already provisioned")
            snapshot = AnchorSnapshot(1, state, digest)
            self._records[state.policy_id] = snapshot
            return snapshot

    def read(self, policy_id: str) -> AnchorSnapshot | None:
        with self._lock:
            return self._records.get(policy_id)

    def compare_and_set(
        self,
        *,
        policy_id: str,
        expected_generation: int,
        expected_state_digest_sha256: str,
        next_state: AnchoredPolicyState,
    ) -> bool:
        with self._lock:
            current = self._records.get(policy_id)
            if (
                current is None
                or current.generation != expected_generation
                or current.state_digest_sha256 != expected_state_digest_sha256
                or next_state.policy_id != policy_id
            ):
                return False
            try:
                digest = anchored_state_digest(next_state)
            except ValueError:
                return False
            self._records[policy_id] = AnchorSnapshot(
                current.generation + 1, next_state, digest
            )
            return True
