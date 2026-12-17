"""Contracta Signed Contract v1 reference parser and verifier.

This module implements SC-01 only: strict text parsing, canonical AST hashing,
Ed25519 signing, and independently pinned signer verification. It does not
implement evidence evaluation or execution-log chaining.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SEMANTICS = "bounds=as-written; equality=passes; evaluation=first-match"
MAX_CONTRACT_BYTES = 64 * 1024
MAX_VALUE = 10**9
MAX_RATIO = 10**6
MAX_STEPS = 10_000

CONTRACT_DOMAIN = b"contracta.v1.contract:"
SIGNATURE_DOMAIN = b"contracta.v1\n"

_SECTION_HEADERS = (
    "¶1.0 identity:",
    "¶2.0 evidence:",
    "¶3.0 rules:",
    "¶4.0 loop:",
    "¶5.0 guarantees:",
)
_CLAUSE_RE = re.compile(r"^¶([1-5])\.(\d+|#) (├──|└──) (.+)$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_VAR_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_SIGNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_RANGE_RE = re.compile(r"^([\[(])([0-9]+), ([0-9]+)([\])])$")
_CMP_RULE_RE = re.compile(
    r"^if ([a-z][a-z0-9_]*) (<=|>=|<|>) ([0-9]+) -> (FAIL|ABSTAIN)$"
)
_RATIO_RULE_RE = re.compile(
    r"^if ([a-z][a-z0-9_]*) <= ([0-9]+)/([0-9]+) \* "
    r"([a-z][a-z0-9_]*) -> PASS$"
)


class ContractaSC01Error(ValueError):
    """A malformed, invalid, or unauthenticated Contracta contract."""


@dataclass(frozen=True)
class SignedContract:
    ast: dict[str, Any]
    digest: str
    signature: str
    public_key: str
    fingerprint: str


def _fail(message: str) -> None:
    raise ContractaSC01Error(message)


def _check_text_hygiene(text: str) -> None:
    if not isinstance(text, str):
        _fail("contract must be text")
    try:
        raw = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        _fail(f"contract is not valid UTF-8 text: {exc}")
    if len(raw) > MAX_CONTRACT_BYTES:
        _fail("contract exceeds 65536-byte limit")
    if "\r" in text:
        _fail("carriage returns are forbidden; use LF line endings")
    if "\ufeff" in text:
        _fail("BOM is forbidden")
    for ch in text:
        category = unicodedata.category(ch)
        if category in {"Cf", "Cc", "Cs"} and ch not in "\n":
            _fail("control, format, and zero-width characters are forbidden")
    for number, line in enumerate(text.split("\n"), 1):
        if line.endswith((" ", "\t")):
            _fail(f"trailing whitespace on line {number}")
        if "\t" in line:
            _fail(f"tabs are forbidden on line {number}")


def _read_section(lines: list[str], cursor: int, section: int,
                  header: str) -> tuple[list[str], int]:
    if cursor >= len(lines) or lines[cursor] != header:
        _fail(f"expected section header {header!r}")
    cursor += 1
    clauses: list[tuple[str, str]] = []
    while cursor < len(lines) and not lines[cursor].startswith("¶"):
        _fail(f"unexpected content in section {section} at line {cursor + 1}")
    while cursor < len(lines):
        line = lines[cursor]
        match = _CLAUSE_RE.fullmatch(line)
        if not match:
            if line == "§ END CONTRACT":
                break
            if line.startswith("¶") and re.match(r"^¶[1-5]\.0 ", line):
                break
            _fail(f"invalid clause syntax at line {cursor + 1}")
        sec, index, connector, content = match.groups()
        if int(sec) != section:
            break
        expected_connector = "└──" if index == "#" else "├──"
        if connector != expected_connector:
            _fail(f"incorrect tree connector at line {cursor + 1}")
        clauses.append((index, content))
        cursor += 1
    if not clauses or clauses[-1][0] != "#":
        _fail(f"section {section} is missing its content-bearing ¶# close")
    if sum(1 for index, _ in clauses if index == "#") != 1:
        _fail(f"section {section} must have exactly one closing clause")
    expected_numbers = [str(i) for i in range(1, len(clauses))] + ["#"]
    if [index for index, _ in clauses] != expected_numbers:
        _fail(f"section {section} clause numbering is not sequential")
    return [content for _, content in clauses], cursor


def _parse_interval(variable: str, value: str) -> dict[str, Any]:
    match = _RANGE_RE.fullmatch(value)
    if not match:
        _fail(f"invalid interval for {variable}")
    left, low_text, high_text, right = match.groups()
    low, high = int(low_text), int(high_text)
    if low > high or (low == high and (left == "(" or right == ")")):
        _fail(f"empty or reversed interval for {variable}")
    if high > MAX_VALUE:
        _fail(f"interval for {variable} exceeds numeric limit")
    return {
        "low": low,
        "low_inclusive": left == "[",
        "high": high,
        "high_inclusive": right == "]",
    }


def parse_contract_body(body: str) -> dict[str, Any]:
    """Parse the unsigned five-section body and return its semantic AST."""
    _check_text_hygiene(body)
    if not body.endswith("\n"):
        _fail("contract body must end with one LF newline")
    lines = body[:-1].split("\n")
    if not lines or lines[-1] != "§ END CONTRACT":
        _fail("missing exact § END CONTRACT marker")
    if any(line == "" for line in lines):
        _fail("blank lines are not permitted in the closed grammar")

    cursor = 0
    identity_lines, cursor = _read_section(lines, cursor, 1, _SECTION_HEADERS[0])
    if len(identity_lines) != 5:
        _fail("identity section requires exactly five clauses")
    identity: dict[str, Any] = {}
    expected_identity = (
        ("name: ", "name"),
        ("version: ", "version"),
        ("formatter: ", "formatter"),
        ("signer: ", "signer"),
        ("semantics: ", "semantics"),
    )
    for content, (prefix, field) in zip(identity_lines, expected_identity):
        if not content.startswith(prefix):
            _fail(f"identity clause must define {field}")
        value = content[len(prefix):]
        if not value:
            _fail(f"identity field {field} is empty")
        if field in {"version", "formatter"}:
            if not re.fullmatch(r"[0-9]+", value):
                _fail(f"{field} must be an integer")
            identity[field] = int(value)
        else:
            identity[field] = value
    if not _NAME_RE.fullmatch(identity["name"]):
        _fail("identity name must be a lowercase ASCII identifier")
    if identity["version"] != 1 or identity["formatter"] != 1:
        _fail("only contract version 1 and formatter version 1 are supported")
    if not _SIGNER_RE.fullmatch(identity["signer"]):
        _fail("signer must be a restricted ASCII identifier")
    if identity["semantics"] != SEMANTICS:
        _fail("unsupported or altered semantic profile")

    evidence_lines, cursor = _read_section(lines, cursor, 2, _SECTION_HEADERS[1])
    if not evidence_lines:
        _fail("evidence section must declare at least one variable")
    evidence: dict[str, Any] = {}
    for content in evidence_lines:
        if ": " not in content:
            _fail("invalid evidence declaration")
        variable, interval = content.split(": ", 1)
        if not _VAR_RE.fullmatch(variable) or variable in evidence:
            _fail(f"invalid or duplicate evidence variable {variable!r}")
        evidence[variable] = _parse_interval(variable, interval)

    rule_lines, cursor = _read_section(lines, cursor, 3, _SECTION_HEADERS[2])
    if len(rule_lines) < 2:
        _fail("rules require at least one condition and a mandatory else")
    rules: list[dict[str, Any]] = []
    for position, content in enumerate(rule_lines):
        if content.startswith("else -> "):
            if position != len(rule_lines) - 1:
                _fail("mandatory else must be the final rule")
            verdict = content[len("else -> "):]
            if verdict not in {"FAIL", "ABSTAIN"}:
                _fail("else verdict must be FAIL or ABSTAIN")
            rules.append({"kind": "else", "verdict": verdict})
            continue
        cmp_match = _CMP_RULE_RE.fullmatch(content)
        ratio_match = _RATIO_RULE_RE.fullmatch(content)
        if cmp_match:
            variable, operator, threshold_text, verdict = cmp_match.groups()
            if variable not in evidence:
                _fail(f"rule references undeclared variable {variable}")
            threshold = int(threshold_text)
            if threshold > MAX_VALUE:
                _fail("comparison threshold exceeds numeric limit")
            rules.append({
                "kind": "comparison", "variable": variable,
                "operator": operator, "threshold": threshold,
                "verdict": verdict,
            })
        elif ratio_match:
            current, numerator_text, denominator_text, previous = ratio_match.groups()
            if current not in evidence or previous not in evidence:
                _fail("ratio rule references undeclared variable")
            numerator, denominator = int(numerator_text), int(denominator_text)
            if denominator == 0:
                _fail("ratio denominator must be positive")
            if numerator >= denominator or denominator > MAX_RATIO:
                _fail("ratio must satisfy 0 <= numerator < denominator <= 1000000")
            rules.append({
                "kind": "ratio", "current": current, "numerator": numerator,
                "denominator": denominator, "previous": previous,
                "verdict": "PASS",
            })
        else:
            _fail(f"unsupported rule grammar: {content!r}")
    if not rules or rules[-1]["kind"] != "else":
        _fail("rules must end with a mandatory else")
    if sum(rule["kind"] == "else" for rule in rules) != 1:
        _fail("rules must contain exactly one else")

    loop_lines, cursor = _read_section(lines, cursor, 4, _SECTION_HEADERS[3])
    if len(loop_lines) != 3:
        _fail("loop section requires exactly three clauses")
    if not loop_lines[0].startswith("max_steps: "):
        _fail("loop must declare max_steps")
    max_steps_text = loop_lines[0][len("max_steps: "):]
    if not re.fullmatch(r"[0-9]+", max_steps_text):
        _fail("max_steps must be an integer")
    max_steps = int(max_steps_text)
    if not 1 <= max_steps <= MAX_STEPS:
        _fail("max_steps must be between 1 and 10000")
    if loop_lines[1] != "continue_on: ABSTAIN":
        _fail("only continue_on: ABSTAIN is supported")
    if loop_lines[2] != "track_digests: contract, closure, payload":
        _fail("unsupported tracked digest declaration")

    guarantee_lines, cursor = _read_section(lines, cursor, 5, _SECTION_HEADERS[4])
    if len(guarantee_lines) != 2:
        _fail("guarantees section requires exactly two clauses")
    if guarantee_lines[0] != "changed_contract: withdraw_prior_verdicts":
        _fail("unsupported contract-change guarantee")
    if guarantee_lines[1] != "no_verdict_without_valid_signature: true":
        _fail("valid signature requirement cannot be disabled")
    if cursor != len(lines) - 1:
        _fail("unexpected text after guarantees section")
    if lines[cursor] != "§ END CONTRACT":
        _fail("missing end marker")

    return {
        "identity": identity,
        "evidence": evidence,
        "rules": rules,
        "loop": {
            "max_steps": max_steps,
            "continue_on": "ABSTAIN",
            "track_digests": ["contract", "closure", "payload"],
        },
        "guarantees": {
            "changed_contract": "withdraw_prior_verdicts",
            "no_verdict_without_valid_signature": True,
        },
    }


def _normalize_json(value: Any, path: str = "$") -> Any:
    if value is None or isinstance(value, bool):
        return value
    if type(value) is int:
        return value
    if isinstance(value, float):
        _fail(f"floating-point value forbidden in canonical AST at {path}")
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [_normalize_json(item, f"{path}[{i}]") for i, item in enumerate(value)]
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                _fail(f"non-string object key at {path}")
            canonical_key = unicodedata.normalize("NFC", key)
            if canonical_key in normalized:
                _fail(f"NFC key collision at {path}: {canonical_key!r}")
            normalized[canonical_key] = _normalize_json(item, f"{path}.{canonical_key}")
        return normalized
    _fail(f"unsupported canonical value at {path}: {type(value).__name__}")


def canonical_ast_bytes(ast: dict[str, Any]) -> bytes:
    normalized = _normalize_json(ast)
    return json.dumps(
        normalized, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def contract_digest(ast: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(CONTRACT_DOMAIN + canonical_ast_bytes(ast)).hexdigest()


def _public_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_contract_body(body: str, private_key: Ed25519PrivateKey) -> str:
    ast = parse_contract_body(body)
    digest = contract_digest(ast)
    signer = ast["identity"]["signer"]
    message = SIGNATURE_DOMAIN + signer.encode("ascii") + b"\n" + digest.encode("ascii")
    public_key = _public_key_bytes(private_key)
    signature = private_key.sign(message)
    fingerprint = hashlib.sha256(public_key).hexdigest()
    return (
        body
        + f"hash: {digest}\n"
        + f"sig: ed25519:{signature.hex()}\n"
        + f"pub: ed25519:{public_key.hex()}\n"
        + f"key: sha256:{fingerprint}\n"
    )


def parse_signed_contract(text: str) -> tuple[str, dict[str, str]]:
    _check_text_hygiene(text)
    marker = "§ END CONTRACT\n"
    if text.count(marker) != 1:
        _fail("signed contract must contain exactly one end marker")
    body_end = text.index(marker) + len(marker)
    body, trailer = text[:body_end], text[body_end:]
    trailer_lines = trailer.splitlines()
    if len(trailer_lines) != 4 or trailer.endswith("\n") is False:
        _fail("signature trailer must contain exactly four LF-terminated lines")
    expected_labels = ("hash: ", "sig: ed25519:", "pub: ed25519:", "key: sha256:")
    parsed: dict[str, str] = {}
    for line, label, field in zip(
        trailer_lines, expected_labels, ("hash", "sig", "pub", "key")
    ):
        if not line.startswith(label):
            _fail(f"signature trailer expected {field}")
        parsed[field] = line[len(label):]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", parsed["hash"]):
        _fail("invalid contract digest syntax")
    if not re.fullmatch(r"[0-9a-f]{128}", parsed["sig"]):
        _fail("invalid Ed25519 signature encoding")
    if not re.fullmatch(r"[0-9a-f]{64}", parsed["pub"]):
        _fail("invalid Ed25519 public-key encoding")
    if not re.fullmatch(r"[0-9a-f]{64}", parsed["key"]):
        _fail("invalid public-key fingerprint syntax")
    return body, parsed


def verify_signed_contract(
    text: str, expected_fingerprint: str
) -> SignedContract:
    """Verify text only against a fingerprint supplied through a trusted channel."""
    if not isinstance(expected_fingerprint, str) or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", expected_fingerprint
    ):
        _fail("an independently trusted sha256 fingerprint is required")
    body, trailer = parse_signed_contract(text)
    ast = parse_contract_body(body)
    digest = contract_digest(ast)
    if trailer["hash"] != digest:
        _fail("contract hash mismatch")
    public_key = bytes.fromhex(trailer["pub"])
    fingerprint = "sha256:" + hashlib.sha256(public_key).hexdigest()
    if trailer["key"] != fingerprint.removeprefix("sha256:"):
        _fail("embedded public-key fingerprint mismatch")
    if fingerprint != expected_fingerprint:
        _fail("public key does not match independently trusted fingerprint")
    message = (
        SIGNATURE_DOMAIN
        + ast["identity"]["signer"].encode("ascii")
        + b"\n"
        + digest.encode("ascii")
    )
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(trailer["sig"]), message
        )
    except (InvalidSignature, ValueError) as exc:
        _fail(f"invalid Ed25519 signature: {exc}")
    return SignedContract(
        ast=ast,
        digest=digest,
        signature="ed25519:" + trailer["sig"],
        public_key="ed25519:" + trailer["pub"],
        fingerprint=fingerprint,
    )
