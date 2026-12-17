"""Deterministic Contracta v2 execution-record hash-chain verifier."""
from __future__ import annotations
import hashlib, json, re
from typing import Any
DOMAIN = b"contracta.v2.execution-record.v1:"
PROFILE = "contracta.v2.execution-log.v1"
GENESIS = "sha256:" + "0" * 64
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\\Z")
KEYS = {"protocol_version","evaluator_semantic_version","contract_digest","run_id","step_index","evidence_digest","source_attestations","selected_clause","verdict","assurance_grade","previous_closure_digest","closure_digest"}
class ExecutionLogError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}"); self.code = code
def _reject(code: str, message: str) -> None: raise ExecutionLogError(code, message)
def _canonical(value: Any) -> bytes:
    try: return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    except (TypeError, ValueError) as exc: _reject("LOG_CANONICALIZATION", str(exc))
def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result: _reject("LOG_SCHEMA", f"duplicate key: {key}")
        result[key] = value
    return result
def verify_execution_log(raw: bytes) -> tuple[str, ...]:
    """Verify canonical JSONL shape, contiguous sequence, and internal chain only."""
    if type(raw) is not bytes: _reject("LOG_ENCODING", "log input must be bytes")
    try: text = raw.decode("ascii")
    except UnicodeDecodeError: _reject("LOG_ENCODING", "log must be ASCII")
    if not text.endswith("\\n") or "\\r" in text: _reject("LOG_CANONICALIZATION", "log must use LF and end with LF")
    lines = text[:-1].split("\\n")
    if not lines or any(not line for line in lines): _reject("LOG_CANONICALIZATION", "empty log or blank record line")
    previous, closures = GENESIS, []
    for expected_index, line in enumerate(lines):
        try: record = json.loads(line, object_pairs_hook=_pairs, parse_constant=lambda _: _reject("LOG_SCHEMA", "non-finite JSON value"))
        except ExecutionLogError: raise
        except (json.JSONDecodeError, TypeError) as exc: _reject("LOG_CANONICALIZATION", f"invalid JSON record: {exc}")
        if type(record) is not dict or set(record) != KEYS: _reject("LOG_SCHEMA", "record must contain exactly the specified fields")
        if _canonical(record).decode("ascii") != line: _reject("LOG_CANONICALIZATION", "record JSON is not canonical")
        if record["protocol_version"] != PROFILE: _reject("LOG_SCHEMA", "unsupported execution-log profile")
        for field in ("evaluator_semantic_version","run_id","selected_clause"):
            if type(record[field]) is not str or not record[field]: _reject("LOG_SCHEMA", f"{field} must be a nonempty string")
        for field in ("contract_digest","evidence_digest","previous_closure_digest","closure_digest"):
            if type(record[field]) is not str or not DIGEST.fullmatch(record[field]): _reject("LOG_SCHEMA", f"{field} must be a canonical SHA-256 digest")
        if type(record["step_index"]) is not int or record["step_index"] < 0: _reject("LOG_SCHEMA", "step_index must be a nonnegative integer")
        if record["step_index"] != expected_index: _reject("LOG_SEQUENCE", "step_index must start at zero and increase by one")
        if record["previous_closure_digest"] != previous: _reject("LOG_CHAIN", "previous closure does not match prior record")
        if type(record["source_attestations"]) is not list or any(type(item) is not str or not DIGEST.fullmatch(item) for item in record["source_attestations"]):
            _reject("LOG_SCHEMA", "source_attestations must be a list of SHA-256 digests")
        if record["verdict"] not in ("PASS","FAIL","ABSTAIN"): _reject("LOG_SCHEMA", "invalid runtime verdict")
        if record["assurance_grade"] not in ("UNWITNESSED","SOURCE_ATTESTED","PARTIALLY_WITNESSED","WITNESSED"): _reject("LOG_SCHEMA", "invalid assurance grade")
        payload = dict(record); claimed = payload.pop("closure_digest")
        actual = "sha256:" + hashlib.sha256(DOMAIN + _canonical(payload)).hexdigest()
        if claimed != actual: _reject("LOG_DIGEST", "execution-record closure digest mismatch")
        previous = claimed; closures.append(claimed)
    return tuple(closures)
