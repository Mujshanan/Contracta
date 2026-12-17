"""Contracta 1.10 canonical identity and artifact binding primitives.

Implements the byte rules in CTIS-001A for already validated ASTs.
It does not define the unresolved source/trailer split or issue trusted
verified-contract capabilities.
"""
from __future__ import annotations

import hashlib
import re
import struct
from typing import Any, Mapping
from cryptography.hazmat.primitives import serialization

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .judgment_v110 import ContractaError, validate_ast

SOURCE_DOMAIN = b"contracta.1.10.source\0"
AST_DOMAIN = b"contracta.1.10.ast\0"
KEY_DOMAIN = b"contracta.1.10.key\0"
SIGNATURE_DOMAIN = b"contracta.1.10.signature\0"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _quote(value: str) -> bytes:
    out = bytearray(b'"')
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ContractaError("SURROGATE_CODE_POINT_FORBIDDEN")
        if ch == '"':
            out.extend(b'\\"')
        elif ch == "\\":
            out.extend(b"\\\\")
        elif cp <= 0x1F:
            out.extend(f"\\u00{cp:02x}".encode("ascii"))
        else:
            out.extend(ch.encode("utf-8"))
    out.extend(b'"')
    return bytes(out)


def canonical_ast_bytes(ast: Any) -> bytes:
    """Serialize a validated AST according to CTIS-001A; no trailing LF."""
    validate_ast(ast)

    def emit(value: Any) -> bytes:
        if value is None or isinstance(value, float):
            raise ContractaError("NONCANONICAL_JSON_VALUE")
        if isinstance(value, bool):
            return b"true" if value else b"false"
        if isinstance(value, int):
            return str(value).encode("ascii")
        if isinstance(value, str):
            return _quote(value)
        if isinstance(value, list):
            return b"[" + b",".join(emit(item) for item in value) + b"]"
        if isinstance(value, dict):
            if not all(isinstance(key, str) for key in value):
                raise ContractaError("NON_STRING_OBJECT_KEY")
            keys = sorted(value.keys(), key=lambda item: tuple(ord(c) for c in item))
            return b"{" + b",".join(_quote(key) + b":" + emit(value[key]) for key in keys) + b"}"
        raise ContractaError(f"UNSUPPORTED_JSON_VALUE:{type(value).__name__}")

    return emit(ast)


def source_digest(source_bytes: bytes) -> bytes:
    return hashlib.sha256(SOURCE_DOMAIN + source_bytes).digest()


def ast_digest(ast: Any) -> bytes:
    return hashlib.sha256(AST_DOMAIN + canonical_ast_bytes(ast)).digest()


def key_fingerprint(public_key_raw: bytes) -> bytes:
    if len(public_key_raw) != 32:
        raise ContractaError("BAD_PUBLIC_KEY_LENGTH")
    return hashlib.sha256(KEY_DOMAIN + public_key_raw).digest()


def signature_message(
    signer_id: str,
    language_version: tuple[int, int],
    formatter_version: tuple[int, int],
    contract_revision: int,
    h_source: bytes,
    h_ast: bytes,
) -> bytes:
    try:
        signer = signer_id.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ContractaError("BAD_SIGNER_ID") from exc
    if not signer or len(signer) > 65535:
        raise ContractaError("BAD_SIGNER_ID_LENGTH")
    if len(h_source) != 32 or len(h_ast) != 32:
        raise ContractaError("BAD_DIGEST_LENGTH")
    if not 0 <= contract_revision <= 2**64 - 1:
        raise ContractaError("REVISION_OUT_OF_RANGE")
    values = (*language_version, *formatter_version)
    if len(values) != 4 or any(type(v) is not int or not 0 <= v <= 2**32 - 1 for v in values):
        raise ContractaError("BAD_VERSION_PAIR")
    return (
        SIGNATURE_DOMAIN
        + struct.pack(">H", len(signer)) + signer
        + struct.pack(">IIIIQ", *values, contract_revision)
        + h_source + h_ast
    )


def sign_contract(
    private_key: Ed25519PrivateKey,
    signer_id: str,
    ast: Mapping[str, Any],
    source_bytes: bytes,
) -> dict[str, str]:
    validate_ast(ast)
    h_source = source_digest(source_bytes)
    h_ast = ast_digest(ast)
    message = signature_message(
        signer_id, tuple(ast["language_version"]), tuple(ast["formatter_version"]),
        int(ast["contract_revision"]), h_source, h_ast,
    )
    public_raw = private_key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    return {
        "signer_id": signer_id,
        "hash_source": h_source.hex(),
        "hash_ast": h_ast.hex(),
        "key": key_fingerprint(public_raw).hex(),
        "pub": public_raw.hex(),
        "sig": private_key.sign(message).hex(),
    }


def verify_contract_signature(
    ast: Mapping[str, Any],
    source_bytes: bytes,
    signature: Mapping[str, str],
    trusted_fingerprint: bytes,
) -> bool:
    """Verify the CTIS signature against an out-of-band trusted fingerprint."""
    validate_ast(ast)
    try:
        required = {"signer_id", "hash_source", "hash_ast", "key", "pub", "sig"}
        if set(signature) != required or not isinstance(source_bytes, bytes):
            return False
        if not re.fullmatch(r"[0-9a-f]{64}", signature["hash_source"]):
            return False
        if not re.fullmatch(r"[0-9a-f]{64}", signature["hash_ast"]):
            return False
        if not re.fullmatch(r"[0-9a-f]{64}", signature["key"]):
            return False
        if not re.fullmatch(r"[0-9a-f]{64}", signature["pub"]):
            return False
        if not re.fullmatch(r"[0-9a-f]{128}", signature["sig"]):
            return False
        public_raw = bytes.fromhex(signature["pub"])
        sig = bytes.fromhex(signature["sig"])
        h_source = source_digest(source_bytes)
        h_ast = ast_digest(ast)
        if len(trusted_fingerprint) != 32 or key_fingerprint(public_raw) != trusted_fingerprint:
            return False
        if signature["key"] != trusted_fingerprint.hex():
            return False
        if signature["hash_source"] != h_source.hex() or signature["hash_ast"] != h_ast.hex():
            return False
        message = signature_message(
            signature["signer_id"], tuple(ast["language_version"]),
            tuple(ast["formatter_version"]), int(ast["contract_revision"]), h_source, h_ast,
        )
        Ed25519PublicKey.from_public_bytes(public_raw).verify(sig, message)
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature, ContractaError):
        return False


def artifact_matches_digest(artifact: Mapping[str, Any], expected_digest: bytes) -> bool:
    """Reject stale verdict/proof/attestation envelopes by semantic digest."""
    return (
        len(expected_digest) == 32
        and artifact.get("contract_ast_digest") == "sha256:" + expected_digest.hex()
    )
