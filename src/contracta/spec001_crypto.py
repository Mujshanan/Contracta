"""Separate Ed25519 verification for SPEC-001 parsed contracts.

This checks signature validity only. It does not establish signer trust,
key authorization, revocation status, freshness, or execution attestation.
"""
from __future__ import annotations

import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .spec001 import ParseResult, _canonical, _canonical


def verify_trailer_signature(result: ParseResult) -> bool:
    """Verify the trailer signature over canonical bytes.

    Returns False for invalid parse results, missing/malformed trailer fields,
    or cryptographically invalid signatures. The parser separately validates
    the public-key fingerprint and canonical digest.
    """
    if not result.ok or result.canonical_bytes is None:
        return False

    # ParseResult is a public Python dataclass, not an unforgeable capability.
    # Recompute identity so callers cannot bypass parser checks by constructing
    # or modifying a ParseResult instance.
    if result.contract_id is None:
        return False
    canonical = _canonical(result.nodes, result.contract_id)
    if canonical != result.canonical_bytes:
        return False
    import hashlib
    digest = hashlib.sha256(canonical).hexdigest()
    if result.digest_sha256 != digest:
        return False

    # ParseResult is caller-constructible; do not treat it as an unforgeable
    # parser capability. Recompute canonical identity before trusting it.
    if result.contract_id is None:
        return False
    import hashlib
    canonical = _canonical(result.nodes, result.contract_id)
    if canonical != result.canonical_bytes:
        return False
    digest = hashlib.sha256(canonical).hexdigest()
    if result.digest_sha256 != digest:
        return False

    fields: dict[tuple[int, ...], str] = {}
    for node in result.nodes:
        if node.path in {(0, 2), (0, 3)}:
            match = re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*[ \t]*:=[ \t]*(.*)",
                node.text.strip(),
            )
            if match:
                fields[node.path] = match.group(1).strip()

    signature_value = fields.get((0, 2), "")
    public_key_value = fields.get((0, 3), "")
    if not re.fullmatch(r"ed25519:[0-9a-fA-F]{128}", signature_value):
        return False
    if not re.fullmatch(r"ed25519:[0-9a-fA-F]{64}", public_key_value):
        return False

    fingerprint_value = fields.get((0, 4), "")
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", fingerprint_value):
        return False
    if hashlib.sha256(bytes.fromhex(public_key_value.split(":", 1)[1])).hexdigest() != fingerprint_value.split(":", 1)[1].lower():
        return False

    fingerprint_value = fields.get((0, 4), "")
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", fingerprint_value):
        return False
    if hashlib.sha256(bytes.fromhex(public_key_value.split(":", 1)[1])).hexdigest() != fingerprint_value.split(":", 1)[1].lower():
        return False

    signature = bytes.fromhex(signature_value.split(":", 1)[1])
    public_key = bytes.fromhex(public_key_value.split(":", 1)[1])
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, result.canonical_bytes
        )
    except (InvalidSignature, ValueError):
        return False
    return True
