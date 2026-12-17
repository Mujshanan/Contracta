"""Authenticated SPEC-001 trust-policy envelopes.

The root public key and rollback high-water mark are supplied by the caller
from independently trusted, durable configuration. This module does not
persist either value or establish the root of trust.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import re
from typing import Any
from collections.abc import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .spec001 import ParseResult
from .spec001_trust import (
    TrustPolicy, TrustedKey, TrustVerdict, _policy_is_well_formed,
    evaluate_signer_trust,
)


class PolicyVerdict(str, Enum):
    TRUSTED = "TRUSTED"
    REJECTED = "REJECTED"
    ABSTAIN = "ABSTAIN"


@dataclass(frozen=True)
class PolicyVerification:
    verdict: PolicyVerdict
    policy: TrustPolicy | None = None
    sequence: int | None = None
    digest_sha256: str | None = None
    reason: str = ""


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-JSON numeric constant: {value}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def canonical_policy_bytes(policy: TrustPolicy, sequence: int) -> bytes:
    """Serialize a validated policy into its sole signed representation."""
    if type(sequence) is not int or sequence < 1:
        raise ValueError("sequence must be a positive exact integer")
    if not _policy_is_well_formed(policy):
        raise ValueError("malformed trust policy")
    obj = {
        "keys": [
            {
                "fingerprint_sha256": entry.fingerprint_sha256,
                "public_key_hex": entry.public_key_hex.lower(),
                "revoked": entry.revoked,
                "scopes": sorted(entry.scopes),
            }
            for entry in sorted(policy.keys, key=lambda item: item.fingerprint_sha256)
        ],
        "policy_id": policy.policy_id,
        "sequence": sequence,
        "version": policy.version,
    }
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def verify_policy_envelope(
    envelope_bytes: bytes,
    *,
    pinned_root_public_key_hex: str | None,
    highest_accepted_sequence: int | None,
    expected_policy_id: str | None,
) -> PolicyVerification:
    """Verify a root-signed policy and enforce a caller-maintained high-water mark.

    highest_accepted_sequence must come from durable, rollback-resistant state.
    The caller must atomically persist the returned sequence before using the
    policy. Passing None is permitted only for a controlled first installation.
    """
    def abstain(reason: str) -> PolicyVerification:
        return PolicyVerification(PolicyVerdict.ABSTAIN, reason=reason)

    if type(envelope_bytes) is not bytes or not envelope_bytes:
        return abstain("missing or invalid envelope bytes")
    if (
        type(pinned_root_public_key_hex) is not str
        or not re.fullmatch(r"[0-9a-fA-F]{64}", pinned_root_public_key_hex)
    ):
        return abstain("missing or malformed out-of-band root key")
    if highest_accepted_sequence is not None and (
        type(highest_accepted_sequence) is not int or highest_accepted_sequence < 0
    ):
        return abstain("invalid rollback high-water mark")

    try:
        decoded = envelope_bytes.decode("utf-8", errors="strict")
        envelope = json.loads(
            decoded,
            object_pairs_hook=_unique_object,
            parse_float=lambda _: (_ for _ in ()).throw(ValueError("float forbidden")),
            parse_constant=_reject_constant,
        )
        if type(envelope) is not dict or set(envelope) != {"policy", "signature"}:
            return abstain("envelope schema mismatch")
        raw = envelope["policy"]
        if type(raw) is not dict or set(raw) != {
            "version", "policy_id", "sequence", "keys"
        }:
            return abstain("policy schema mismatch")
        sequence = raw["sequence"]
        if type(sequence) is not int or sequence < 1:
            return abstain("invalid policy sequence")
        if type(raw["keys"]) is not list:
            return abstain("invalid key collection")
        entries: list[TrustedKey] = []
        for item in raw["keys"]:
            if type(item) is not dict or set(item) != {
                "fingerprint_sha256", "public_key_hex", "scopes", "revoked"
            }:
                return abstain("key entry schema mismatch")
            if type(item["scopes"]) is not list:
                return abstain("scope collection must be an array")
            entries.append(TrustedKey(
                item["fingerprint_sha256"],
                item["public_key_hex"],
                tuple(item["scopes"]),
                item["revoked"],
            ))
        policy = TrustPolicy(raw["version"], raw["policy_id"], tuple(entries))
        if not _policy_is_well_formed(policy):
            return abstain("policy validation failed")
        if (
            type(expected_policy_id) is not str
            or policy.policy_id != expected_policy_id
        ):
            return abstain("policy ID does not match out-of-band expected identity")
        signature_hex = envelope["signature"]
        if type(signature_hex) is not str or not re.fullmatch(
            r"[0-9a-fA-F]{128}", signature_hex
        ):
            return abstain("signature encoding malformed")
        canonical = canonical_policy_bytes(policy, sequence)
        digest = hashlib.sha256(canonical).hexdigest()
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError):
        return abstain("malformed policy envelope")

    try:
        root = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(pinned_root_public_key_hex)
        )
        root.verify(bytes.fromhex(signature_hex), canonical)
    except (InvalidSignature, ValueError):
        return PolicyVerification(
            PolicyVerdict.REJECTED, sequence=sequence, digest_sha256=digest,
            reason="root signature verification failed",
        )
    if highest_accepted_sequence is not None and sequence <= highest_accepted_sequence:
        return PolicyVerification(
            PolicyVerdict.REJECTED, sequence=sequence, digest_sha256=digest,
            reason="authenticated policy rollback or replay detected",
        )

    return PolicyVerification(
        PolicyVerdict.TRUSTED, policy=policy, sequence=sequence,
        digest_sha256=digest, reason="authenticated policy; persist sequence atomically",
    )



def evaluate_authenticated_signer_trust(
    parse_result: object,
    envelope_bytes: bytes,
    *,
    pinned_root_public_key_hex: str | None,
    highest_accepted_sequence: int | None,
    expected_policy_id: str,
    required_scope: str,
    persist_sequence: Callable[
        [int | None, int, str, str, str], bool
    ] | None,
) -> tuple[TrustVerdict, PolicyVerification]:
    """Authenticate, durably advance policy sequence, then authorize a signer.

    The function deliberately accepts raw envelope bytes, never a
    caller-constructible PolicyVerification as an authentication capability.
    persist_sequence must atomically compare-and-set the supplied previous
    sequence and bind policy ID, pinned-root fingerprint, and policy digest.
    It returns True only after durable persistence succeeds. Rollback resistance
    remains a property of the host storage and operational controls.
    """
    if type(parse_result) is not ParseResult or not parse_result.ok:
        return TrustVerdict.ABSTAIN, PolicyVerification(
            PolicyVerdict.ABSTAIN, reason="invalid contract parse result"
        )

    verification = verify_policy_envelope(
        envelope_bytes,
        pinned_root_public_key_hex=pinned_root_public_key_hex,
        highest_accepted_sequence=highest_accepted_sequence,
        expected_policy_id=expected_policy_id,
    )
    if (
        verification.verdict != PolicyVerdict.TRUSTED
        or type(verification.policy) is not TrustPolicy
        or type(verification.sequence) is not int
    ):
        return TrustVerdict.ABSTAIN, verification

    if not callable(persist_sequence):
        return TrustVerdict.ABSTAIN, PolicyVerification(
            PolicyVerdict.ABSTAIN,
            sequence=verification.sequence,
            digest_sha256=verification.digest_sha256,
            reason="durable sequence persistence callback required",
        )
    try:
        root_fingerprint = hashlib.sha256(
            bytes.fromhex(pinned_root_public_key_hex)
        ).hexdigest()
        persisted = persist_sequence(
            highest_accepted_sequence,
            verification.sequence,
            verification.policy.policy_id,
            root_fingerprint,
            verification.digest_sha256,
        )
    except Exception:
        persisted = False
    if type(persisted) is not bool or not persisted:
        return TrustVerdict.ABSTAIN, PolicyVerification(
            PolicyVerdict.ABSTAIN,
            sequence=verification.sequence,
            digest_sha256=verification.digest_sha256,
            reason="atomic policy sequence persistence failed",
        )

    verdict = evaluate_signer_trust(
        parse_result, verification.policy, required_scope
    )
    return verdict, verification
