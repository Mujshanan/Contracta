"""Signed terminal checkpoints for Contracta v2 execution logs."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from contracta_execution_log import ExecutionLogError, _canonical, _pairs, verify_execution_log

DOMAIN = b"contracta.v2.execution-checkpoint.v1:"
PROFILE = "contracta.v2.execution-checkpoint.v1"
CHECKPOINT_KEYS = {
    "protocol_version", "run_id", "contract_digest", "record_count",
    "final_step_index", "final_closure_digest", "signer_fingerprint",
    "public_key", "signature",
}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
HEX_KEY = re.compile(r"[0-9a-f]{64}\Z")
HEX_SIGNATURE = re.compile(r"[0-9a-f]{128}\Z")


def _reject(code: str, message: str) -> None:
    raise ExecutionLogError(code, message)


def verify_execution_checkpoint(
    raw_log: bytes, checkpoint_raw: bytes, trusted_fingerprint: str
) -> dict[str, Any]:
    """Verify the log chain and a signed checkpoint against an external trust pin.

    The embedded public key is never trusted by itself. The caller supplies the
    independently provisioned SHA-256 fingerprint. This authenticates the
    committed prefix boundary; it does not prove that no records were omitted
    before the signer created the checkpoint.
    """
    closures = verify_execution_log(raw_log)
    if type(checkpoint_raw) is not bytes:
        _reject("CHECKPOINT_ENCODING", "checkpoint input must be bytes")
    try:
        checkpoint_text = checkpoint_raw.decode("ascii")
    except UnicodeDecodeError:
        _reject("CHECKPOINT_ENCODING", "checkpoint must be ASCII")
    try:
        checkpoint = json.loads(
            checkpoint_text,
            object_pairs_hook=_pairs,
            parse_constant=lambda _: _reject("CHECKPOINT_SCHEMA", "non-finite JSON value"),
        )
    except ExecutionLogError:
        raise
    except (json.JSONDecodeError, TypeError) as exc:
        _reject("CHECKPOINT_CANONICALIZATION", f"invalid checkpoint JSON: {exc}")
    if type(checkpoint) is not dict or set(checkpoint) != CHECKPOINT_KEYS:
        _reject("CHECKPOINT_SCHEMA", "checkpoint must contain exactly the specified fields")
    if _canonical(checkpoint).decode("ascii") != checkpoint_text:
        _reject("CHECKPOINT_CANONICALIZATION", "checkpoint JSON is not canonical")

    if checkpoint["protocol_version"] != PROFILE:
        _reject("CHECKPOINT_SCHEMA", "unsupported checkpoint profile")
    for field in ("run_id",):
        if type(checkpoint[field]) is not str or not checkpoint[field]:
            _reject("CHECKPOINT_SCHEMA", f"{field} must be a nonempty string")
    for field in ("contract_digest", "final_closure_digest", "signer_fingerprint"):
        if type(checkpoint[field]) is not str or not DIGEST.fullmatch(checkpoint[field]):
            _reject("CHECKPOINT_SCHEMA", f"{field} must be a canonical SHA-256 digest")
    for field in ("record_count", "final_step_index"):
        if type(checkpoint[field]) is not int or checkpoint[field] < 0:
            _reject("CHECKPOINT_SCHEMA", f"{field} must be a nonnegative integer")
    if checkpoint["record_count"] == 0 or checkpoint["final_step_index"] != checkpoint["record_count"] - 1:
        _reject("CHECKPOINT_SCHEMA", "record count and final sequence index are inconsistent")
    if type(checkpoint["public_key"]) is not str or not HEX_KEY.fullmatch(checkpoint["public_key"]):
        _reject("CHECKPOINT_SCHEMA", "public_key must be 32-byte lowercase hex")
    if type(checkpoint["signature"]) is not str or not HEX_SIGNATURE.fullmatch(checkpoint["signature"]):
        _reject("CHECKPOINT_SCHEMA", "signature must be 64-byte lowercase hex")

    records = [json.loads(line) for line in raw_log.decode("ascii")[:-1].split("\n")]
    last = records[-1]
    if checkpoint["record_count"] != len(records):
        _reject("CHECKPOINT_MISMATCH", "checkpoint record count does not match log")
    if checkpoint["final_step_index"] != last["step_index"]:
        _reject("CHECKPOINT_MISMATCH", "checkpoint final sequence index does not match log")
    if checkpoint["final_closure_digest"] != closures[-1]:
        _reject("CHECKPOINT_MISMATCH", "checkpoint final closure does not match log")
    if any(
        row["run_id"] != checkpoint["run_id"]
        or row["contract_digest"] != checkpoint["contract_digest"]
        for row in records
    ):
        _reject("CHECKPOINT_MISMATCH", "checkpoint run or contract identity does not match every record")

    if type(trusted_fingerprint) is not str or not DIGEST.fullmatch(trusted_fingerprint):
        _reject("CHECKPOINT_TRUST", "external trust pin must be a canonical SHA-256 fingerprint")
    public_key_bytes = bytes.fromhex(checkpoint["public_key"])
    actual_fingerprint = "sha256:" + hashlib.sha256(public_key_bytes).hexdigest()
    if checkpoint["signer_fingerprint"] != actual_fingerprint:
        _reject("CHECKPOINT_KEY", "embedded signer fingerprint does not match public key")
    if trusted_fingerprint != actual_fingerprint:
        _reject("CHECKPOINT_TRUST", "signer does not match independently supplied trust pin")

    payload = dict(checkpoint)
    signature = bytes.fromhex(payload.pop("signature"))
    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
            signature, DOMAIN + _canonical(payload)
        )
    except (InvalidSignature, ValueError):
        _reject("CHECKPOINT_SIGNATURE", "terminal checkpoint signature is invalid")

    return {
        "run_id": checkpoint["run_id"],
        "contract_digest": checkpoint["contract_digest"],
        "record_count": checkpoint["record_count"],
        "final_step_index": checkpoint["final_step_index"],
        "final_closure_digest": checkpoint["final_closure_digest"],
        "signer_fingerprint": actual_fingerprint,
    }
