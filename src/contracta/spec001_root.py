"""Authenticated root rotation and recovery for SPEC-001 policy envelopes.

Normal rotation requires the current root signature and successor proof of
possession. Recovery requires a separately pinned recovery-authority signature
and successor proof of possession. Both transitions are sequence-preserving
and epoch-monotonic; storage commits are atomic.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .spec001_policy_store import PolicyStateError, SQLitePolicyStateStore


class RootTransitionVerdict(str, Enum):
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    ABSTAIN = "ABSTAIN"


@dataclass(frozen=True)
class RootTransition:
    verdict: RootTransitionVerdict
    policy_id: str | None = None
    previous_root_fingerprint_sha256: str | None = None
    next_root_public_key_hex: str | None = None
    next_root_fingerprint_sha256: str | None = None
    policy_sequence: int | None = None
    root_epoch: int | None = None
    mode: str | None = None
    digest_sha256: str | None = None
    reason: str = ""


def canonical_root_transition_bytes(transition: dict[str, object]) -> bytes:
    """Return the unique signed representation after exact schema validation."""
    required = {
        "version", "policy_id", "previous_root_fingerprint_sha256",
        "next_root_public_key_hex", "next_root_fingerprint_sha256",
        "policy_sequence", "root_epoch", "mode",
    }
    if type(transition) is not dict or set(transition) != required:
        raise ValueError("root transition schema mismatch")
    if transition["version"] != "SPEC-001-ROOT/1":
        raise ValueError("unsupported root transition version")
    if type(transition["policy_id"]) is not str or not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_.-]{0,63}", transition["policy_id"]
    ):
        raise ValueError("invalid policy ID")
    for name in ("previous_root_fingerprint_sha256", "next_root_fingerprint_sha256"):
        if type(transition[name]) is not str or not re.fullmatch(r"[0-9a-f]{64}", transition[name]):
            raise ValueError("invalid root fingerprint")
    if type(transition["next_root_public_key_hex"]) is not str or not re.fullmatch(
        r"[0-9a-fA-F]{64}", transition["next_root_public_key_hex"]
    ):
        raise ValueError("invalid successor public key")
    public_bytes = bytes.fromhex(transition["next_root_public_key_hex"])
    if hashlib.sha256(public_bytes).hexdigest() != transition["next_root_fingerprint_sha256"]:
        raise ValueError("successor key fingerprint mismatch")
    if type(transition["policy_sequence"]) is not int or transition["policy_sequence"] < 1:
        raise ValueError("invalid policy sequence")
    if type(transition["root_epoch"]) is not int or transition["root_epoch"] < 1:
        raise ValueError("invalid root epoch")
    if transition["mode"] not in ("ROTATE", "RECOVER"):
        raise ValueError("invalid root transition mode")
    return json.dumps(
        transition, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def verify_root_transition(
    envelope_bytes: bytes,
    *,
    expected_policy_id: str,
    current_root_public_key_hex: str,
    current_policy_sequence: int,
    current_root_epoch: int,
    recovery_authority_public_key_hex: str | None = None,
) -> RootTransition:
    """Verify signatures and exact continuity against independently read state."""
    def abstain(reason: str) -> RootTransition:
        return RootTransition(RootTransitionVerdict.ABSTAIN, reason=reason)

    if type(envelope_bytes) is not bytes or not envelope_bytes:
        return abstain("missing transition envelope")
    if type(expected_policy_id) is not str or not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_.-]{0,63}", expected_policy_id
    ):
        return abstain("missing or malformed expected policy ID")
    if type(current_root_public_key_hex) is not str or not re.fullmatch(
        r"[0-9a-fA-F]{64}", current_root_public_key_hex
    ):
        return abstain("missing or malformed current root")
    if type(current_policy_sequence) is not int or current_policy_sequence < 1:
        return abstain("invalid current policy sequence")
    if type(current_root_epoch) is not int or current_root_epoch < 0:
        return abstain("invalid current root epoch")

    try:
        raw = json.loads(envelope_bytes.decode("utf-8", errors="strict"))
        if type(raw) is not dict or set(raw) != {
            "transition", "authorization_signature", "successor_proof"
        }:
            return abstain("transition envelope schema mismatch")
        transition = raw["transition"]
        canonical = canonical_root_transition_bytes(transition)
        authorization = raw["authorization_signature"]
        successor_proof = raw["successor_proof"]
        if type(authorization) is not str or not re.fullmatch(r"[0-9a-fA-F]{128}", authorization):
            return abstain("malformed authorization signature")
        if type(successor_proof) is not str or not re.fullmatch(r"[0-9a-fA-F]{128}", successor_proof):
            return abstain("malformed successor proof")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return abstain("malformed root transition")

    digest = hashlib.sha256(canonical).hexdigest()
    old_fingerprint = hashlib.sha256(bytes.fromhex(current_root_public_key_hex)).hexdigest()
    if (
        transition["policy_id"] != expected_policy_id
        or transition["previous_root_fingerprint_sha256"] != old_fingerprint
        or transition["policy_sequence"] != current_policy_sequence
        or transition["root_epoch"] != current_root_epoch + 1
    ):
        return RootTransition(
            RootTransitionVerdict.REJECTED, digest_sha256=digest,
            reason="transition does not extend current policy/root state",
        )

    mode = transition["mode"]
    if mode == "ROTATE":
        authorization_key_hex = current_root_public_key_hex
    else:
        authorization_key_hex = recovery_authority_public_key_hex
        if type(authorization_key_hex) is not str or not re.fullmatch(
            r"[0-9a-fA-F]{64}", authorization_key_hex
        ):
            return abstain("recovery requires an out-of-band pinned recovery authority")

    try:
        Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(authorization_key_hex)
        ).verify(bytes.fromhex(authorization), canonical)
        Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(transition["next_root_public_key_hex"])
        ).verify(bytes.fromhex(successor_proof), canonical)
    except (InvalidSignature, ValueError):
        return RootTransition(
            RootTransitionVerdict.REJECTED, digest_sha256=digest,
            reason="authorization or successor proof signature failed",
        )

    return RootTransition(
        RootTransitionVerdict.VERIFIED,
        policy_id=transition["policy_id"],
        previous_root_fingerprint_sha256=transition["previous_root_fingerprint_sha256"],
        next_root_public_key_hex=transition["next_root_public_key_hex"].lower(),
        next_root_fingerprint_sha256=transition["next_root_fingerprint_sha256"],
        policy_sequence=transition["policy_sequence"],
        root_epoch=transition["root_epoch"],
        mode=mode,
        digest_sha256=digest,
        reason="root transition cryptographically verified",
    )


def apply_root_transition(
    envelope_bytes: bytes,
    *,
    store: SQLitePolicyStateStore,
    expected_policy_id: str,
    recovery_authority_public_key_hex: str | None = None,
) -> RootTransition:
    """Verify against stored state and atomically append the root transition."""
    try:
        state = store.read_state(expected_policy_id)
        root_state = store.read_root_state(expected_policy_id)
    except (PolicyStateError, ValueError):
        return RootTransition(RootTransitionVerdict.ABSTAIN, reason="trusted state unavailable")
    if state is None or root_state is None:
        return RootTransition(RootTransitionVerdict.ABSTAIN, reason="policy state is not initialized")
    current_root, sequence, _policy_digest = state
    root_epoch, _last_transition = root_state
    # The store contains only the root fingerprint. The caller must provide the
    # exact public key pinned out-of-band; the fingerprint binds it to storage.
    return RootTransition(
        RootTransitionVerdict.ABSTAIN,
        reason="apply_root_transition requires current root public key material; use apply_root_transition_with_current_key",
    )


def apply_root_transition_with_current_key(
    envelope_bytes: bytes,
    *,
    store: SQLitePolicyStateStore,
    expected_policy_id: str,
    current_root_public_key_hex: str,
    recovery_authority_public_key_hex: str | None = None,
) -> RootTransition:
    """Verify then atomically change root identity without changing policy sequence."""
    try:
        state = store.read_state(expected_policy_id)
        root_state = store.read_root_state(expected_policy_id)
    except (PolicyStateError, ValueError):
        return RootTransition(RootTransitionVerdict.ABSTAIN, reason="trusted state unavailable")
    if state is None or root_state is None:
        return RootTransition(RootTransitionVerdict.ABSTAIN, reason="policy state is not initialized")
    stored_fingerprint, sequence, _policy_digest = state
    root_epoch, _last_transition = root_state
    if (
        type(current_root_public_key_hex) is not str
        or not re.fullmatch(r"[0-9a-fA-F]{64}", current_root_public_key_hex)
        or hashlib.sha256(bytes.fromhex(current_root_public_key_hex)).hexdigest() != stored_fingerprint
    ):
        return RootTransition(RootTransitionVerdict.ABSTAIN, reason="current root key does not match durable pin")
    verified = verify_root_transition(
        envelope_bytes,
        expected_policy_id=expected_policy_id,
        current_root_public_key_hex=current_root_public_key_hex,
        current_policy_sequence=sequence,
        current_root_epoch=root_epoch,
        recovery_authority_public_key_hex=recovery_authority_public_key_hex,
    )
    if verified.verdict is not RootTransitionVerdict.VERIFIED:
        return verified
    try:
        committed = store.commit_root_transition(
            policy_id=expected_policy_id,
            expected_sequence=sequence,
            expected_root_fingerprint=stored_fingerprint,
            next_root_fingerprint=verified.next_root_fingerprint_sha256,
            next_root_epoch=verified.root_epoch,
            transition_digest=verified.digest_sha256,
            mode=verified.mode,
        )
    except (PolicyStateError, ValueError):
        committed = False
    if not committed:
        return RootTransition(
            RootTransitionVerdict.ABSTAIN,
            digest_sha256=verified.digest_sha256,
            reason="atomic root transition commit failed or state changed concurrently",
        )
    return verified
