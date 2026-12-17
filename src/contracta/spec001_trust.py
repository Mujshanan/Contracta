"""Fail-closed signer authorization for SPEC-001.

This reference layer evaluates a parsed document against an externally
provisioned, versioned trust policy. It does not authenticate policy delivery.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import re

from .spec001 import ParseResult
from .spec001_crypto import verify_trailer_signature


class TrustVerdict(str, Enum):
    TRUSTED = "TRUSTED"
    REJECTED = "REJECTED"
    ABSTAIN = "ABSTAIN"


@dataclass(frozen=True)
class TrustedKey:
    fingerprint_sha256: str
    public_key_hex: str
    scopes: tuple[str, ...]
    revoked: bool = False


@dataclass(frozen=True)
class TrustPolicy:
    version: str
    policy_id: str
    keys: tuple[TrustedKey, ...]


def _policy_is_well_formed(policy: TrustPolicy) -> bool:
    if type(policy) is not TrustPolicy:
        return False
    if type(policy.version) is not str or type(policy.policy_id) is not str:
        return False
    if type(policy.keys) is not tuple or policy.version != "SPEC-001-TRUST/1":
        return False
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", policy.policy_id):
        return False

    seen: set[str] = set()
    for entry in policy.keys:
        if type(entry) is not TrustedKey or type(entry.revoked) is not bool:
            return False
        if (
            type(entry.fingerprint_sha256) is not str
            or type(entry.public_key_hex) is not str
            or type(entry.scopes) is not tuple
            or not entry.scopes
        ):
            return False
        if not re.fullmatch(r"[0-9a-f]{64}", entry.fingerprint_sha256):
            return False
        if not re.fullmatch(r"[0-9a-fA-F]{64}", entry.public_key_hex):
            return False
        if any(
            type(scope) is not str
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", scope)
            for scope in entry.scopes
        ):
            return False
        if len(set(entry.scopes)) != len(entry.scopes):
            return False

        key = bytes.fromhex(entry.public_key_hex)
        if hashlib.sha256(key).hexdigest() != entry.fingerprint_sha256:
            return False
        if entry.fingerprint_sha256 in seen:
            return False
        seen.add(entry.fingerprint_sha256)

    return True


def evaluate_signer_trust(
    result: ParseResult, policy: TrustPolicy, required_scope: str
) -> TrustVerdict:
    """Check signature, key identity, revocation, and exact scope authorization.

    Invalid/missing policy or scope information abstains. An explicitly
    revoked/unauthorized key or invalid signature is rejected.
    """
    if type(result) is not ParseResult:
        return TrustVerdict.ABSTAIN
    if not _policy_is_well_formed(policy):
        return TrustVerdict.ABSTAIN
    if type(required_scope) is not str or not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", required_scope
    ):
        return TrustVerdict.ABSTAIN
    if not result.ok or result.canonical_bytes is None:
        return TrustVerdict.ABSTAIN

    fields: dict[tuple[int, ...], str] = {}
    for node in result.nodes:
        if node.path in {(0, 3), (0, 4)}:
            match = re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*[ \t]*:=[ \t]*(.*)",
                node.text.strip(),
            )
            if match:
                fields[node.path] = match.group(1).strip()

    public_value = fields.get((0, 3), "")
    fingerprint_value = fields.get((0, 4), "")
    if not re.fullmatch(r"ed25519:[0-9a-fA-F]{64}", public_value):
        return TrustVerdict.ABSTAIN
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", fingerprint_value):
        return TrustVerdict.ABSTAIN

    public_hex = public_value.split(":", 1)[1].lower()
    fingerprint_hex = fingerprint_value.split(":", 1)[1].lower()
    matching = [
        entry for entry in policy.keys
        if entry.fingerprint_sha256 == fingerprint_hex
        and entry.public_key_hex.lower() == public_hex
    ]
    if not matching:
        return TrustVerdict.ABSTAIN

    entry = matching[0]
    if entry.revoked or required_scope not in entry.scopes:
        return TrustVerdict.REJECTED
    if not verify_trailer_signature(result):
        return TrustVerdict.REJECTED
    return TrustVerdict.TRUSTED
