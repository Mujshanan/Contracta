"""Contracta Judgment Language 1.10 strict Python validation kernel.

This module is deliberately separate from Contracta Core v1 and SC-01.
It validates the JSON AST/evidence boundary; it does not parse the signed
surface, verify Ed25519 signatures, or issue trusted verifier attestations.
"""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Mapping

PROFILE = "contracta.judgment"
EVIDENCE_PROFILE = "contracta.evidence"
VERSION = [1, 10]
MAX_AST_NODES = 4096
MAX_DEPTH = 32
MAX_ARRAY = 12
MAX_BITS = 4096
IDENT = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
INT_TEXT = re.compile(r"^(0|-?[1-9][0-9]*)$")
UINT_TEXT = re.compile(r"^(0|[1-9][0-9]*)$")
POS_UINT_TEXT = re.compile(r"^[1-9][0-9]*$")
OPS = {
    "add": (2, 2), "sub": (2, 2), "mul": (2, 2),
    "min": (2, 2), "max": (2, 2), "abs": (1, 1),
    "clamp": (3, 3), "ratio": (2, 2), "percent": (2, 2),
    "sum": (1, 1), "count": (1, 1), "max_of": (1, 1),
    "lt": (2, 2), "lte": (2, 2), "gt": (2, 2), "gte": (2, 2), "eq": (2, 2), "ne": (2, 2),
}


class ContractaError(ValueError):
    """Invalid 1.10 input or AST."""


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ContractaError(f"DUPLICATE_JSON_KEY:{key}")
        out[key] = value
    return out


def _reject_float(value: str) -> None:
    raise ContractaError(f"FLOAT_FORBIDDEN:{value}")


def _reject_constant(value: str) -> None:
    raise ContractaError(f"NON_JSON_CONSTANT:{value}")


def strict_loads(data: str | bytes, *, max_bytes: int = 1_048_576) -> Any:
    """Decode JSON while rejecting duplicate keys, floats, NaN and Infinity."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if len(raw) > max_bytes:
        raise ContractaError("SOURCE_TOO_LARGE")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ContractaError("UTF8_BOM_FORBIDDEN")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ContractaError("INVALID_UTF8") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_pairs,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except ContractaError:
        raise
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ContractaError("INVALID_JSON") from exc


def canonical_json(value: Any) -> bytes:
    """Canonical JSON subset; caller must validate the AST before use."""
    _check_json_tree(value)
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _check_json_tree(value: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ContractaError("MAX_DEPTH_EXCEEDED")
    if value is None:
        raise ContractaError("JSON_NULL_FORBIDDEN")
    if isinstance(value, float):
        raise ContractaError("FLOAT_FORBIDDEN")
    if isinstance(value, bool) or isinstance(value, int):
        return
    if isinstance(value, str):
        if unicodedata.normalize("NFC", value) != value:
            raise ContractaError("STRING_NOT_NFC")
        return
    if isinstance(value, list):
        for item in value:
            _check_json_tree(item, depth + 1)
        return
    if isinstance(value, dict):
        normalized: set[str] = set()
        for key, item in value.items():
            if not isinstance(key, str):
                raise ContractaError("NON_STRING_OBJECT_KEY")
            nkey = unicodedata.normalize("NFC", key)
            if nkey != key:
                raise ContractaError("KEY_NOT_NFC")
            if nkey in normalized:
                raise ContractaError("NFC_KEY_COLLISION")
            normalized.add(nkey)
            _check_json_tree(item, depth + 1)
        return
    raise ContractaError(f"UNSUPPORTED_JSON_VALUE:{type(value).__name__}")


def _keys(obj: Any, required: set[str], optional: set[str] = frozenset(), where: str = "object") -> None:
    if not isinstance(obj, dict):
        raise ContractaError(f"EXPECTED_OBJECT:{where}")
    missing = sorted(required - obj.keys())
    extra = sorted(obj.keys() - required - optional)
    if missing:
        raise ContractaError(f"MISSING_FIELDS:{where}:{','.join(missing)}")
    if extra:
        raise ContractaError(f"UNKNOWN_FIELDS:{where}:{','.join(extra)}")


def _identifier(value: Any, where: str) -> str:
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        raise ContractaError(f"BAD_IDENTIFIER:{where}")
    return value


def _int_text(value: Any, where: str, *, positive: bool = False) -> int:
    pattern = POS_UINT_TEXT if positive else INT_TEXT
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ContractaError(f"BAD_INTEGER_TEXT:{where}")
    number = int(value)
    if number.bit_length() > MAX_BITS:
        raise ContractaError(f"INTEGER_TOO_LARGE:{where}")
    return number


def _numeric_node(node: Any, where: str) -> Fraction:
    if not isinstance(node, dict):
        raise ContractaError(f"BAD_NUMERIC_NODE:{where}")
    if node.get("node") == "Int":
        _keys(node, {"node", "value"}, where=where)
        return Fraction(_int_text(node["value"], where))
    if node.get("node") == "Rational":
        _keys(node, {"node", "numerator", "denominator"}, where=where)
        n = _int_text(node["numerator"], where)
        d = _int_text(node["denominator"], where, positive=True)
        result = Fraction(n, d)
        if str(result.numerator) != node["numerator"] or str(result.denominator) != node["denominator"]:
            raise ContractaError(f"NONCANONICAL_RATIONAL:{where}")
        return result
    raise ContractaError(f"BAD_NUMERIC_TAG:{where}")


def _expr_type(expr: Any, env: Mapping[str, str], depth: int = 0, count: list[int] | None = None) -> str:
    if count is None:
        count = [0]
    count[0] += 1
    if count[0] > MAX_AST_NODES or depth > MAX_DEPTH:
        raise ContractaError("AST_RESOURCE_LIMIT")
    if not isinstance(expr, dict) or not isinstance(expr.get("node"), str):
        raise ContractaError("BAD_EXPRESSION_NODE")
    tag = expr["node"]
    if tag == "Int":
        _keys(expr, {"node", "value"}, where="Int")
        _int_text(expr["value"], "expression")
        return "Int"
    if tag == "Rational":
        _numeric_node(expr, "expression")
        return "Rational"
    if tag == "Bool":
        _keys(expr, {"node", "value"}, where="Bool")
        if not isinstance(expr["value"], bool):
            raise ContractaError("BAD_BOOL")
        return "Bool"
    if tag == "Ref":
        _keys(expr, {"node", "name"}, where="Ref")
        name = _identifier(expr["name"], "reference")
        if name not in env:
            raise ContractaError(f"UNKNOWN_REFERENCE:{name}")
        return env[name]
    if tag != "Call":
        raise ContractaError(f"UNKNOWN_EXPRESSION_TAG:{tag}")
    _keys(expr, {"node", "op", "args"}, where="Call")
    op, args = expr["op"], expr["args"]
    if op not in OPS or not isinstance(args, list):
        raise ContractaError("UNKNOWN_OPERATOR_OR_BAD_ARGS")
    lo, hi = OPS[op]
    if not lo <= len(args) <= hi:
        raise ContractaError(f"BAD_ARITY:{op}")
    types = [_expr_type(a, env, depth + 1, count) for a in args]
    numeric = {"Int", "Rational"}
    if op in {"sum", "count", "max_of"}:
        if types[0] != "Array<Int>":
            raise ContractaError(f"{op.upper()}_REQUIRES_ARRAY_REF")
        return "Int"
    if op == "abs":
        if types[0] not in numeric:
            raise ContractaError("TYPE_ERROR:abs")
        return types[0]
    if op == "clamp":
        if any(t not in numeric for t in types):
            raise ContractaError("TYPE_ERROR:clamp")
        return "Rational" if "Rational" in types else "Int"
    if op in {"lt", "lte", "gt", "gte", "eq", "ne"}:
        if any(t not in numeric for t in types):
            raise ContractaError(f"TYPE_ERROR:{op}")
        return "Bool"
    if any(t not in numeric for t in types):
        raise ContractaError(f"TYPE_ERROR:{op}")
    if op in {"ratio", "percent"} or "Rational" in types:
        return "Rational"
    return "Int"


def validate_ast(ast: Any) -> dict[str, Any]:
    """Validate the canonical AST's structural and basic typing invariants."""
    _check_json_tree(ast)
    _keys(ast, {"profile", "language_version", "formatter_version", "contract_revision",
                "definitions", "identity", "evidence", "rules", "loop", "guarantees"},
          where="ast")
    if ast["profile"] != PROFILE or ast["language_version"] != VERSION:
        raise ContractaError("UNSUPPORTED_PROFILE_OR_VERSION")
    for field in ("language_version", "formatter_version"):
        v = ast[field]
        if not isinstance(v, list) or len(v) != 2 or any(type(x) is not int or x < 0 or x > 2**32-1 for x in v):
            raise ContractaError(f"BAD_VERSION_PAIR:{field}")
    _int_text(ast["contract_revision"], "contract_revision", positive=True)
    _keys(ast["definitions"], {"constants", "preconditions"}, where="definitions")
    if not isinstance(ast["definitions"]["constants"], list) or not isinstance(ast["definitions"]["preconditions"], list):
        raise ContractaError("BAD_DEFINITIONS_CONTAINER")
    _keys(ast["identity"], {"contract_id"}, {"title", "domain"}, "identity")
    _keys(ast["loop"], {"max_steps", "continue_on"}, where="loop")
    if ast["loop"] != {"max_steps": 1, "continue_on": "NONE"}:
        raise ContractaError("UNSUPPORTED_LOOP_POLICY")
    if not isinstance(ast["definitions"], dict) or not all(
        isinstance(ast[k], list) for k in ("evidence", "rules", "guarantees")
    ):
        raise ContractaError("BAD_SECTION_CONTAINER")
    _identifier(ast["identity"]["contract_id"], "contract_id")

    env: dict[str, str] = {}
    arrays: set[str] = set()
    declarations = ast["evidence"]
    if len(declarations) > MAX_AST_NODES:
        raise ContractaError("AST_RESOURCE_LIMIT")
    for d in declarations:
        if not isinstance(d, dict) or d.get("kind") not in {"scalar", "array", "derived"}:
            raise ContractaError("BAD_DECLARATION")
        kind = d["kind"]
        if kind == "scalar":
            _keys(d, {"kind", "id", "type", "min", "max", "provenance"}, where="scalar")
            if d["type"] != "Int":
                raise ContractaError("UNSUPPORTED_SCALAR_TYPE")
            low, high = _int_text(d["min"], d["id"]), _int_text(d["max"], d["id"])
            if low > high: raise ContractaError(f"INVERTED_RANGE:{d['id']}")
            typ = "Int"
        elif kind == "array":
            _keys(d, {"kind", "id", "type", "element_min", "element_max", "min_count",
                      "max_count", "provenance"}, where="array")
            if d["type"] != "Array<Int>": raise ContractaError("UNSUPPORTED_ARRAY_TYPE")
            low, high = _int_text(d["element_min"], d["id"]), _int_text(d["element_max"], d["id"])
            if low > high: raise ContractaError(f"INVERTED_RANGE:{d['id']}")
            if type(d["min_count"]) is not int or type(d["max_count"]) is not int or not 0 <= d["min_count"] <= d["max_count"] <= MAX_ARRAY:
                raise ContractaError(f"BAD_ARRAY_CARDINALITY:{d['id']}")
            typ = "Array<Int>"; arrays.add(d["id"])
        else:
            _keys(d, {"kind", "id", "type", "expression", "min", "max", "dependencies"}, where="derived")
            if d["type"] not in {"Int", "Rational"}: raise ContractaError("BAD_DERIVED_TYPE")
            low, high = _numeric_node(d["min"], d["id"]), _numeric_node(d["max"], d["id"])
            if low > high: raise ContractaError(f"INVERTED_RANGE:{d['id']}")
            typ = d["type"]
        name = _identifier(d["id"], "declaration")
        if name in env: raise ContractaError(f"DUPLICATE_IDENTIFIER:{name}")
        env[name] = typ
        if not isinstance(d.get("provenance", "derived"), str) and kind != "derived":
            raise ContractaError(f"BAD_PROVENANCE:{name}")

    # Build the complete symbol table before validating expressions (forward refs allowed).
    for d in declarations:
        if d["kind"] == "derived":
            actual = _expr_type(d["expression"], env)
            if actual != d["type"]:
                raise ContractaError(f"DERIVED_TYPE_MISMATCH:{d['id']}")
            deps = d["dependencies"]
            if not isinstance(deps, list) or len(set(deps)) != len(deps):
                raise ContractaError(f"BAD_DEPENDENCIES:{d['id']}")
            for dep in deps:
                if dep not in env: raise ContractaError(f"UNKNOWN_DEPENDENCY:{dep}")
    _validate_dependency_cycles(declarations)

    for p in ast["definitions"]["preconditions"]:
        _keys(p, {"id", "predicate"}, where="precondition")
        _identifier(p["id"], "precondition")
        if _expr_type(p["predicate"], env) != "Bool":
            raise ContractaError(f"PRECONDITION_NOT_BOOL:{p['id']}")
    for c in ast["definitions"]["constants"]:
        _keys(c, {"id", "type", "value"}, where="constant")
        _identifier(c["id"], "constant")
        if c["type"] not in {"Int", "Rational", "Bool"} or _expr_type(c["value"], env) != c["type"]:
            raise ContractaError(f"BAD_CONSTANT:{c['id']}")
    if not ast["rules"]:
        raise ContractaError("NO_RULES")
    for i, rule in enumerate(ast["rules"]):
        _keys(rule, {"id", "predicate", "verdict"}, {"unconditional_else"}, "rule")
        _identifier(rule["id"], "rule")
        is_else = rule.get("unconditional_else", False)
        if type(is_else) is not bool: raise ContractaError("BAD_ELSE_FLAG")
        if i == len(ast["rules"]) - 1:
            if is_else is not True or rule["predicate"] != {"node": "Bool", "value": True}:
                raise ContractaError("FINAL_RULE_MUST_BE_UNCONDITIONAL_ELSE")
        elif is_else:
            raise ContractaError("EARLY_ELSE_RULE")
        if rule["verdict"] not in {"PASS", "FAIL", "ABSTAIN"}:
            raise ContractaError("BAD_VERDICT")
        if _expr_type(rule["predicate"], env) != "Bool":
            raise ContractaError(f"RULE_NOT_BOOL:{rule['id']}")
    for g in ast["guarantees"]:
        _keys(g, {"id", "statement"}, where="guarantee")
        _identifier(g["id"], "guarantee")
        if not isinstance(g["statement"], str) or not g["statement"]:
            raise ContractaError("BAD_GUARANTEE")
    return ast


def _validate_dependency_cycles(declarations: list[dict[str, Any]]) -> None:
    graph = {d["id"]: d.get("dependencies", []) for d in declarations if d["kind"] == "derived"}
    visiting: set[str] = set()
    done: set[str] = set()
    def visit(node: str) -> None:
        if node in visiting: raise ContractaError(f"DEPENDENCY_CYCLE:{node}")
        if node in done: return
        visiting.add(node)
        for dep in graph.get(node, []):
            visit(dep)
        visiting.remove(node); done.add(node)
    for node in sorted(graph): visit(node)


@dataclass(frozen=True)
class EvidenceAdmission:
    values: Mapping[str, Any]
    payload_digest: str | None = None


def validate_evidence(ast: Mapping[str, Any], envelope: Any) -> EvidenceAdmission:
    """Validate only caller-provided primitive evidence; no gates are accepted here."""
    validate_ast(ast)
    _keys(envelope, {"profile", "language_version", "contract_revision",
                     "contract_ast_digest", "payload"}, where="evidence_envelope")
    if envelope["profile"] != EVIDENCE_PROFILE or envelope["language_version"] != VERSION:
        raise ContractaError("BAD_EVIDENCE_PROFILE")
    if envelope["contract_revision"] != ast["contract_revision"]:
        raise ContractaError("CONTRACT_REVISION_MISMATCH")
    if not isinstance(envelope["contract_ast_digest"], str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", envelope["contract_ast_digest"]):
        raise ContractaError("BAD_CONTRACT_AST_DIGEST")
    payload = envelope["payload"]
    if not isinstance(payload, dict): raise ContractaError("PAYLOAD_NOT_OBJECT")
    primitive = {d["id"]: d for d in ast["evidence"] if d["kind"] in {"scalar", "array"}}
    missing = sorted(primitive.keys() - payload.keys())
    extra = sorted(payload.keys() - primitive.keys())
    if missing: raise ContractaError(f"MISSING_EVIDENCE:{','.join(missing)}")
    if extra: raise ContractaError(f"EXTRA_EVIDENCE:{','.join(extra)}")
    admitted: dict[str, Any] = {}
    for name in sorted(primitive):
        decl, item = primitive[name], payload[name]
        if not isinstance(item, dict): raise ContractaError(f"BAD_EVIDENCE_ITEM:{name}")
        if decl["kind"] == "scalar":
            _keys(item, {"type", "value"}, where=f"evidence:{name}")
            if item["type"] != "Int": raise ContractaError(f"BAD_TYPE:{name}")
            val = _int_text(item["value"], name)
            if not int(decl["min"]) <= val <= int(decl["max"]):
                raise ContractaError(f"OUT_OF_RANGE:{name}")
            admitted[name] = val
        else:
            _keys(item, {"type", "values"}, where=f"evidence:{name}")
            if item["type"] != "Array<Int>" or not isinstance(item["values"], list):
                raise ContractaError(f"BAD_ARRAY_TYPE:{name}")
            vals = item["values"]
            if not int(decl["min_count"]) <= len(vals) <= int(decl["max_count"]):
                raise ContractaError(f"BAD_COUNT:{name}")
            out = []
            for index, raw in enumerate(vals):
                val = _int_text(raw, f"{name}[{index}]")
                if not int(decl["element_min"]) <= val <= int(decl["element_max"]):
                    raise ContractaError(f"OUT_OF_RANGE:{name}[{index}]")
                out.append(val)
            admitted[name] = tuple(out)
    return EvidenceAdmission(admitted)


def evaluate_expression(expr: Mapping[str, Any], values: Mapping[str, Any]) -> Any:
    """Evaluate a validated expression using Python integers and exact Fraction."""
    tag = expr["node"]
    if tag == "Int": return int(expr["value"])
    if tag == "Rational": return _numeric_node(expr, "runtime")
    if tag == "Bool": return expr["value"]
    if tag == "Ref": return values[expr["name"]]
    op = expr["op"]
    args = [evaluate_expression(a, values) for a in expr["args"]]
    if op == "add": return args[0] + args[1]
    if op == "sub": return args[0] - args[1]
    if op == "mul": return args[0] * args[1]
    if op == "min": return min(args)
    if op == "max": return max(args)
    if op == "abs": return abs(args[0])
    if op == "lt": return args[0] < args[1]
    if op == "lte": return args[0] <= args[1]
    if op == "gt": return args[0] > args[1]
    if op == "gte": return args[0] >= args[1]
    if op == "eq": return args[0] == args[1]
    if op == "ne": return args[0] != args[1]
    if op == "clamp":
        if args[1] > args[2]: raise ContractaError("INVALID_CLAMP_BOUNDS")
        return min(max(args[0], args[1]), args[2])
    if op == "ratio": return Fraction(args[0]) / Fraction(args[1])
    if op == "percent": return Fraction(args[0]) * 100 / Fraction(args[1])
    if op == "sum": return sum(args[0])
    if op == "count": return len(args[0])
    if op == "max_of": return max(args[0]) if args[0] else 0
    raise ContractaError(f"UNKNOWN_OPERATOR:{op}")
