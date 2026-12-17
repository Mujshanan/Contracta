"""Contracta v2 Text Grammar v1 parser and signed-contract verifier."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_DOCUMENT_BYTES = 65_536
MAX_LINE_BYTES = 384
MAX_CLAUSES_TOTAL = 256
MAX_CLAUSES_PER_SECTION = 64
MAX_UINT = (1 << 63) - 1
CORE_DOMAIN = b"contracta.v2.core.v1:"
MANIFEST_DOMAIN = b"contracta.v2.manifest.v1:"
CONTRACT_DOMAIN = b"contracta.v2.contract.v1:"
SIGNATURE_DOMAIN = b"contracta.v2.signature.v1:"
IDENT = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
UINT = re.compile(r"(?:0|[1-9][0-9]*)\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
HEX_SIG = re.compile(r"[0-9a-f]{128}\Z")
HEX_KEY = re.compile(r"[0-9a-f]{64}\Z")
MANIFEST_KEYS = {
    "contract_core_digest", "proof_artifact_digest", "reference_data_digest",
    "exam_spec_digest", "mandatory_profile_digest", "generator", "generator_version",
}


class ContractaV2Error(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code, self.message = code, message


def reject(code: str, message: str) -> None:
    raise ContractaV2Error(code, message)


def ident(value: str, field: str) -> str:
    if type(value) is not str or not IDENT.fullmatch(value):
        reject("LEXICAL_IDENTIFIER", f"invalid {field} identifier")
    return value


def uint(value: str, field: str, positive: bool = False) -> int:
    if not UINT.fullmatch(value):
        reject("LEXICAL_FORBIDDEN", f"{field} must be a canonical nonnegative integer")
    n = int(value)
    if n > MAX_UINT or (positive and n == 0):
        reject("STATIC_VALIDATION", f"{field} is outside its permitted range")
    return n


def check_document(raw: bytes, signed: bool) -> list[str]:
    if not isinstance(raw, bytes):
        reject("INPUT_ENCODING", "source must be bytes")
    if len(raw) > MAX_DOCUMENT_BYTES:
        reject("INPUT_LIMIT", "document exceeds 65536 bytes")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        reject("LEXICAL_ASCII", "source must contain ASCII bytes only")
    if b"\r" in raw:
        reject("LINE_ENDING", "only LF line endings are permitted")
    if not raw.endswith(b"\n"):
        reject("GRAMMAR", "document must end with one LF")
    lines = text[:-1].split("\n")
    if not lines or any(not line for line in lines):
        reject("GRAMMAR", "blank lines are forbidden")
    for i, line in enumerate(lines, 1):
        if len(line.encode("ascii")) > MAX_LINE_BYTES:
            reject("INPUT_LIMIT", f"line {i} exceeds {MAX_LINE_BYTES} bytes")
        if any(ord(c) < 0x20 or ord(c) > 0x7e for c in line):
            reject("LEXICAL_FORBIDDEN", f"non-printable byte on line {i}")
        if line.startswith(" ") or line.endswith(" ") or "  " in line:
            reject("LEXICAL_FORBIDDEN", f"noncanonical spacing on line {i}")
    if signed:
        ends = [i for i, line in enumerate(lines) if line == "END CONTRACTA 2"]
        if len(ends) != 1 or ends[0] + 5 != len(lines):
            reject("TRAILER_SHAPE", "end marker must be followed by exactly four trailer lines")
    elif lines[-1] != "END CONTRACTA 2":
        reject("GRAMMAR", "body must end with END CONTRACTA 2")
    return lines


def section(lines: list[str], pos: int, name: str) -> tuple[list[str], int]:
    if pos >= len(lines) or lines[pos] != f"[{name}]":
        reject("GRAMMAR_SECTION", f"expected section [{name}]")
    pos += 1
    seal = f"-- end {name} --"
    clauses = []
    while pos < len(lines) and lines[pos] != seal:
        m = re.fullmatch(r"([1-9][0-9]*) (.+)", lines[pos])
        if not m:
            reject("GRAMMAR", f"invalid clause syntax in section {name}")
        number = int(m.group(1))
        if number <= len(clauses):
            reject("GRAMMAR_DUPLICATE", f"duplicate clause number in {name}")
        if number != len(clauses) + 1:
            reject("GRAMMAR_SEQUENCE", f"nonsequential clause number in {name}")
        clauses.append(m.group(2))
        if len(clauses) > MAX_CLAUSES_PER_SECTION:
            reject("INPUT_LIMIT", f"section {name} exceeds clause limit")
        pos += 1
    if pos >= len(lines) or lines[pos] != seal or not clauses:
        reject("GRAMMAR_SECTION", f"missing seal or empty section {name}")
    return clauses, pos + 1


def canonical_json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=True, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("ascii")
    except (TypeError, ValueError) as exc:
        reject("CANONICALIZATION", f"cannot serialize canonical JSON: {exc}")


def parse_manifest(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes) or len(raw) > MAX_DOCUMENT_BYTES:
        reject("INPUT_LIMIT", "manifest must be bytes within document limit")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        reject("LEXICAL_ASCII", "manifest must be ASCII")
    def pairs(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                reject("GRAMMAR_DUPLICATE", f"duplicate manifest key {k}")
            out[k] = v
        return out
    def no_number(_):
        reject("LEXICAL_FORBIDDEN", "numeric JSON values are not permitted in the manifest")
    try:
        obj = json.loads(text, object_pairs_hook=pairs, parse_float=no_number,
                         parse_int=no_number, parse_constant=no_number)
    except ContractaV2Error:
        raise
    except (json.JSONDecodeError, TypeError) as exc:
        reject("GRAMMAR", f"invalid manifest JSON: {exc}")
    if type(obj) is not dict or set(obj) != MANIFEST_KEYS:
        reject("STATIC_VALIDATION", "manifest must contain exactly seven specified keys")
    for key in MANIFEST_KEYS - {"generator", "generator_version"}:
        if type(obj[key]) is not str or not DIGEST.fullmatch(obj[key]):
            reject("STATIC_VALIDATION", f"invalid digest in manifest field {key}")
    ident(obj["generator"], "generator")
    if type(obj["generator_version"]) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}\Z", obj["generator_version"]):
        reject("STATIC_VALIDATION", "generator_version must be a short ASCII version token")
    if canonical_json_bytes(obj) != raw:
        reject("CANONICALIZATION", "manifest is not canonical JSON")
    return obj


def parse_contract_body(body: bytes) -> dict[str, Any]:
    lines = check_document(body, signed=False)
    if lines[0] != "CONTRACTA 2":
        reject("GRAMMAR", "expected CONTRACTA 2 preamble")
    pos = 1
    ids, pos = section(lines, pos, "identity")
    evs, pos = section(lines, pos, "evidence")
    rls, pos = section(lines, pos, "rules")
    loops, pos = section(lines, pos, "loop")
    gs, pos = section(lines, pos, "guarantees")
    if pos != len(lines) - 1 or lines[pos] != "END CONTRACTA 2":
        reject("GRAMMAR_SECTION", "sections must be followed by END CONTRACTA 2")
    if sum(map(len, (ids, evs, rls, loops, gs))) > MAX_CLAUSES_TOTAL:
        reject("INPUT_LIMIT", "total clause limit exceeded")

    if len(ids) != 5:
        reject("STATIC_VALIDATION", "identity requires exactly five clauses")
    values = {}
    for line, key in zip(ids, ("id", "version", "signer", "tier", "manifest")):
        prefix = key + ": "
        if not line.startswith(prefix):
            reject("GRAMMAR", f"identity clause must define {key}")
        values[key] = line[len(prefix):]
    contract_id = ident(values["id"], "contract id")
    signer = ident(values["signer"], "signer")
    if values["version"] != "2":
        reject("STATIC_VALIDATION", "only protocol version 2 is supported")
    if values["tier"] not in {"L0", "L1", "L2", "L3", "L4"}:
        reject("STATIC_VALIDATION", "tier must be L0 through L4")
    if not DIGEST.fullmatch(values["manifest"]):
        reject("STATIC_VALIDATION", "invalid examination manifest digest")

    evidence, evidence_ids = [], set()
    ev_re = re.compile(
        r"field: ([a-z][a-z0-9_]{0,63}) type: nat unit: ([a-z][a-z0-9_]{0,63}) "
        r"lower: (0|[1-9][0-9]*|-[1-9][0-9]*) upper: (0|[1-9][0-9]*|-[1-9][0-9]*) "
        r"source: ([a-z][a-z0-9_]{0,63}) freshness_ms: (0|[1-9][0-9]*) uncertainty: exact\Z"
    )
    for line in evs:
        m = ev_re.fullmatch(line)
        if not m:
            reject("GRAMMAR", "invalid evidence declaration")
        field, unit, lo_s, hi_s, source, fresh_s = m.groups()
        if field in evidence_ids:
            reject("GRAMMAR_DUPLICATE", f"duplicate evidence field {field}")
        evidence_ids.add(field)
        lo, hi = int(lo_s), int(hi_s)
        fresh = uint(fresh_s, "freshness")
        if lo < 0 or hi < 0:
            reject("STATIC_VALIDATION", f"negative bounds are forbidden for {field}")
        if lo > MAX_UINT or hi > MAX_UINT:
            reject("STATIC_VALIDATION", f"bounds exceed the permitted range for {field}")
        if lo > hi:
            reject("STATIC_VALIDATION", f"reversed bounds for {field}")
        evidence.append({"field_id": field, "quantity_type": "nat", "unit": unit,
                         "lower": lo, "upper": hi, "source_id": source,
                         "freshness_ms": fresh, "uncertainty": "exact"})

    rules, clause_ids, default = [], set(), False
    rule_re = re.compile(
        r"clause: ([a-z][a-z0-9_]{0,63}) verdict: (PASS|FAIL) when: "
        r"([a-z][a-z0-9_]{0,63}) (<=|>=|==|<|>) (0|[1-9][0-9]*)\Z"
    )
    for i, line in enumerate(rls):
        if line == "clause: default verdict: ABSTAIN when: default":
            if default or i != len(rls) - 1:
                reject("STATIC_VALIDATION", "exactly one default clause must be last")
            default = True
            rules.append({"clause_id": "default", "verdict": "ABSTAIN",
                          "condition": {"kind": "default"}})
            continue
        m = rule_re.fullmatch(line)
        if not m:
            reject("GRAMMAR_RULE", "invalid ordinary rule")
        clause, verdict, field, op, val = m.groups()
        if default or clause == "default" or clause in clause_ids:
            reject("GRAMMAR_DUPLICATE", f"reserved or duplicate rule id {clause}")
        if field not in evidence_ids:
            reject("STATIC_VALIDATION", f"undeclared evidence field {field}")
        clause_ids.add(clause)
        rules.append({"clause_id": clause, "verdict": verdict,
                      "condition": {"kind": "compare", "field_id": field,
                                    "operator": op, "value": uint(val, "rule value")}})
    if not default:
        reject("STATIC_VALIDATION", "mandatory ABSTAIN default is missing")

    if len(loops) != 1 or not loops[0].startswith("max_steps: "):
        reject("STATIC_VALIDATION", "loop requires exactly one max_steps clause")
    max_steps = uint(loops[0][len("max_steps: "):], "max_steps", positive=True)

    guarantees, req_ids = [], set()
    for line in gs:
        m = re.fullmatch(r"requirement: ([a-z][a-z0-9_]{0,63}) mandatory: (true|false)\Z", line)
        if m:
            req, mandatory = m.groups()
            if req in req_ids:
                reject("GRAMMAR_DUPLICATE", f"duplicate requirement {req}")
            req_ids.add(req)
            guarantees.append({"requirement_id": req, "mandatory": mandatory == "true"})
        elif line.startswith("note: "):
            note = line[6:]
            if not 1 <= len(note) <= 80 or note.endswith(" ") or "  " in note:
                reject("STATIC_VALIDATION", "note must be 1 to 80 bytes with canonical spacing")
        else:
            reject("GRAMMAR", "guarantees accept requirement or note clauses only")

    return {
        "protocol": "contracta", "version": 2,
        "identity": {"contract_id": contract_id, "signer_id": signer,
                     "tier": values["tier"],
                     "examination_manifest_digest": values["manifest"]},
        "evidence": evidence, "rules": rules, "loop": {"max_steps": max_steps},
        "guarantees": guarantees,
    }


def canonical_ast_bytes(ast: Mapping[str, Any]) -> bytes:
    if type(ast) is not dict:
        reject("CANONICALIZATION", "AST root must be an object")
    return canonical_json_bytes(ast)


def core_digest(ast: Mapping[str, Any]) -> str:
    core = json.loads(canonical_ast_bytes(dict(ast)).decode("ascii"))
    core["identity"].pop("examination_manifest_digest")
    return "sha256:" + hashlib.sha256(CORE_DOMAIN + canonical_json_bytes(core)).hexdigest()


def manifest_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(MANIFEST_DOMAIN + raw).hexdigest()


def contract_digest(ast: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(CONTRACT_DOMAIN + canonical_ast_bytes(dict(ast))).hexdigest()


def trailer(lines: list[str]) -> dict[str, str]:
    specs = (("hash: ", "hash"), ("sig: ed25519:", "signature"),
             ("pub: ed25519:", "public_key"), ("key: sha256:", "fingerprint"))
    out = {}
    for line, (prefix, key) in zip(lines[-4:], specs):
        if not line.startswith(prefix):
            reject("TRAILER_SHAPE", f"expected {key} trailer")
        out[key] = line[len(prefix):]
    if not DIGEST.fullmatch(out["hash"]) or not HEX_SIG.fullmatch(out["signature"]):
        reject("TRAILER_ENCODING", "invalid digest or signature encoding")
    if not HEX_KEY.fullmatch(out["public_key"]) or not HEX_KEY.fullmatch(out["fingerprint"]):
        reject("TRAILER_ENCODING", "invalid public key or fingerprint encoding")
    return out


@dataclass(frozen=True)
class VerifiedContract:
    _canonical_ast: bytes
    digest: str
    signer_id: str
    fingerprint: str
    manifest_digest: str

    @property
    def ast(self) -> dict[str, Any]:
        return json.loads(self._canonical_ast.decode("ascii"))

    @property
    def canonical_bytes(self) -> bytes:
        return bytes(self._canonical_ast)


def verify_signed_contract(
    source: bytes, manifest_bytes: bytes, trusted_fingerprint: str,
    *, artifacts: Mapping[str, bytes] | None = None,
) -> VerifiedContract:
    """Verify source, manifest, optional artifact bytes, trust pin, and signature."""
    lines = check_document(source, signed=True)
    if not isinstance(trusted_fingerprint, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}\Z", trusted_fingerprint):
        reject("FINGERPRINT_MISMATCH", "independently provisioned SHA-256 trust pin required")
    body_lines = lines[:-4]
    ast = parse_contract_body(("\n".join(body_lines) + "\n").encode("ascii"))
    manifest = parse_manifest(manifest_bytes)
    actual_manifest = manifest_digest(manifest_bytes)
    if ast["identity"]["examination_manifest_digest"] != actual_manifest:
        reject("DIGEST_MISMATCH", "contract does not bind supplied manifest")
    actual_core = core_digest(ast)
    if manifest["contract_core_digest"] != actual_core:
        reject("DIGEST_MISMATCH", "manifest core digest does not match AST")
    artifact_fields = ("proof_artifact_digest", "reference_data_digest",
                       "exam_spec_digest", "mandatory_profile_digest")
    if artifacts is not None:
        if set(artifacts) != set(artifact_fields):
            reject("STATIC_VALIDATION", "all four manifest artifacts must be supplied together")
        for field in artifact_fields:
            payload = artifacts[field]
            if not isinstance(payload, bytes):
                reject("INPUT_ENCODING", f"artifact {field} must be bytes")
            actual = "sha256:" + hashlib.sha256(payload).hexdigest()
            if actual != manifest[field]:
                reject("DIGEST_MISMATCH", f"manifest artifact mismatch: {field}")
    sig = trailer(lines)
    actual_contract = contract_digest(ast)
    if sig["hash"] != actual_contract:
        reject("DIGEST_MISMATCH", "contract digest does not match canonical AST")
    public_key = bytes.fromhex(sig["public_key"])
    fingerprint = hashlib.sha256(public_key).hexdigest()
    if sig["fingerprint"] != fingerprint or trusted_fingerprint.removeprefix("sha256:") != fingerprint:
        reject("FINGERPRINT_MISMATCH", "public key does not match embedded and external fingerprints")
    message = (SIGNATURE_DOMAIN + actual_contract.removeprefix("sha256:").encode("ascii")
               + b"\n" + ast["identity"]["signer_id"].encode("ascii"))
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(sig["signature"]), message)
    except (InvalidSignature, ValueError):
        reject("SIGNATURE_INVALID", "Ed25519 signature verification failed")
    return VerifiedContract(canonical_ast_bytes(ast), actual_contract,
                            ast["identity"]["signer_id"], "sha256:" + fingerprint,
                            actual_manifest)
