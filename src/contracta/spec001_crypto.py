"""Separate Ed25519 verification for SPEC-001 parsed contracts.

This verifies the signed canonical identity. It does not establish signer
trust, key authorization, revocation status, freshness, or execution attestation.
"""
from __future__ import annotations

import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .spec001 import Node, ParseResult, _canonical


def verify_trailer_signature(result: ParseResult) -> bool:
    """Verify an Ed25519 trailer against independently recomputed identity.

    ParseResult is a public, caller-constructible dataclass. Therefore this
    function revalidates its shape, canonical bytes, digest, trailer hash,
    and key fingerprint before checking the signature.
    """
    if type(result) is not ParseResult:
        return False
    if type(result.diagnostics) is not tuple or result.diagnostics:
        return False
    if type(result.contract_id) is not str or not result.contract_id:
        return False
    if type(result.nodes) is not tuple or not result.nodes:
        return False
    if any(
        type(node) is not Node
        or type(node.path) is not tuple
        or len(node.path) < 2
        or any(type(part) is not int or part < 0 for part in node.path)
        or type(node.text) is not str
        for node in result.nodes
    ):
        return False
    paths = [node.path for node in result.nodes]
    if len(paths) != len(set(paths)):
        return False
    if type(result.canonical_bytes) is not bytes:
        return False
    if type(result.digest_sha256) is not str:
        return False

    try:
        canonical = _canonical(result.nodes, result.contract_id)
    except (TypeError, ValueError):
        return False
    if canonical != result.canonical_bytes:
        return False

    digest = hashlib.sha256(canonical).hexdigest()
    if result.digest_sha256 != digest:
        return False

    fields: dict[tuple[int, ...], str] = {}
    for node in result.nodes:
        if node.path in {(0, 1), (0, 2), (0, 3), (0, 4)}:
            match = re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*[ \t]*:=[ \t]*(.*)",
                node.text.strip(),
            )
            if not match:
                return False
            fields[node.path] = match.group(1).strip()

    if set(fields) != {(0, 1), (0, 2), (0, 3), (0, 4)}:
        return False

    hash_value = fields[(0, 1)]
    signature_value = fields[(0, 2)]
    public_key_value = fields[(0, 3)]
    fingerprint_value = fields[(0, 4)]
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", hash_value):
        return False
    if hash_value.split(":", 1)[1].lower() != digest:
        return False
    if not re.fullmatch(r"ed25519:[0-9a-fA-F]{128}", signature_value):
        return False
    if not re.fullmatch(r"ed25519:[0-9a-fA-F]{64}", public_key_value):
        return False
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", fingerprint_value):
        return False

    signature = bytes.fromhex(signature_value.split(":", 1)[1])
    public_key_bytes = bytes.fromhex(public_key_value.split(":", 1)[1])
    fingerprint = hashlib.sha256(public_key_bytes).hexdigest()
    if fingerprint != fingerprint_value.split(":", 1)[1].lower():
        return False

    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
            signature, canonical
        )
    except (InvalidSignature, ValueError):
        return False
    return True
