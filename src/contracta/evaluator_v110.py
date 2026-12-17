"""Contracta Judgment Language 1.10 executable evaluation pipeline.

This module composes the strict AST/evidence validators with the normative
precondition, derived-value, and first-match phases in CLS-003. It does not
verify signatures or verifier attestations; those remain admission-boundary
responsibilities.
"""
from __future__ import annotations

from fractions import Fraction
from typing import Any, Mapping

from .judgment_v110 import (
    MAX_BITS,
    ContractaError,
    evaluate_expression,
    validate_ast,
    validate_evidence,
)

MAX_EVALUATION_OPS = 10_000


def _references(expr: Any) -> set[str]:
    if not isinstance(expr, dict):
        return set()
    if expr.get("node") == "Ref":
        return {expr["name"]}
    if expr.get("node") == "Call":
        out: set[str] = set()
        for arg in expr.get("args", []):
            out.update(_references(arg))
        return out
    return set()


def _topological_derived(declarations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    derived = {d["id"]: d for d in declarations if d["kind"] == "derived"}
    state: dict[str, int] = {}
    ordered: list[dict[str, Any]] = []

    def visit(name: str) -> None:
        mark = state.get(name, 0)
        if mark == 1:
            raise ContractaError(f"DEPENDENCY_CYCLE:{name}")
        if mark == 2:
            return
        state[name] = 1
        declaration = derived[name]
        for dependency in sorted(declaration["dependencies"]):
            if dependency in derived:
                visit(dependency)
        state[name] = 2
        ordered.append(declaration)

    for name in sorted(derived):
        visit(name)
    return ordered


def _expression_cost(expr: Any) -> int:
    if not isinstance(expr, dict):
        return 1
    if expr.get("node") == "Call":
        return 1 + sum(_expression_cost(arg) for arg in expr.get("args", []))
    return 1


def _check_value_size(value: Any, where: str) -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value).bit_length() > MAX_BITS:
            raise ContractaError(f"INTEGER_TOO_LARGE:{where}")
        return
    if isinstance(value, Fraction):
        if value.numerator.bit_length() > MAX_BITS or value.denominator.bit_length() > MAX_BITS:
            raise ContractaError(f"RATIONAL_TOO_LARGE:{where}")
        return
    if isinstance(value, (tuple, list)):
        for index, item in enumerate(value):
            _check_value_size(item, f"{where}[{index}]")


def _bound_fraction(node: Mapping[str, Any]) -> Fraction:
    if node["node"] == "Int":
        return Fraction(int(node["value"]), 1)
    return Fraction(int(node["numerator"]), int(node["denominator"]))


def _within(value: Any, low: Any, high: Any) -> bool:
    return Fraction(low) <= Fraction(value) <= Fraction(high)


def evaluate_contract(ast: Any, envelope: Any) -> dict[str, Any]:
    """Evaluate a validated 1.10 contract; invalid evidence fails closed.

    Invalid contract ASTs raise ContractaError (REJECT: no judgment).
    Evidence, precondition, derived-range, and runtime failures return ABSTAIN.
    """
    validate_ast(ast)

    definitions = ast["definitions"]
    declarations = ast["evidence"]

    # Complete execution-plan checks belong to static admission, before
    # primitive evidence is inspected.
    derived_ids = {d["id"] for d in declarations if d["kind"] == "derived"}
    for precondition in definitions["preconditions"]:
        if _references(precondition["predicate"]) & derived_ids:
            raise ContractaError(f"PRECONDITION_DEPENDS_ON_DERIVED:{precondition['id']}")

    declaration_ids = {d["id"] for d in declarations}
    constant_ids = [c["id"] for c in definitions["constants"]]
    if len(set(constant_ids)) != len(constant_ids) or declaration_ids.intersection(constant_ids):
        raise ContractaError("DUPLICATE_CONSTANT_IDENTIFIER")
    for section, items in (
        ("precondition", definitions["preconditions"]),
        ("rule", ast["rules"]),
        ("guarantee", ast["guarantees"]),
    ):
        identifiers = [item["id"] for item in items]
        if len(set(identifiers)) != len(identifiers):
            raise ContractaError(f"DUPLICATE_{section.upper()}_IDENTIFIER")

    for declaration in declarations:
        if declaration["kind"] != "derived":
            continue
        actual = _references(declaration["expression"])
        declared = set(declaration["dependencies"])
        if actual != declared:
            raise ContractaError(f"DEPENDENCY_SET_MISMATCH:{declaration['id']}")
    derived_order = _topological_derived(declarations)

    try:
        admission = validate_evidence(ast, envelope)
    except ContractaError as exc:
        return {
            "verdict": "ABSTAIN",
            "cause": str(exc),
            "matched_rule": None,
            "execution_status": "COMPLETED",
            "env": {},
            "derived": {},
        }

    values: dict[str, Any] = dict(admission.values)
    # Constants are evaluated in declaration order. Current 1.10 constants
    # may refer only to already-admitted evidence under the current AST typer.
    for constant in definitions["constants"]:
        try:
            value = evaluate_expression(constant["value"], values)
            _check_value_size(value, constant["id"])
            values[constant["id"]] = value
        except (ContractaError, KeyError, ZeroDivisionError, TypeError, ValueError):
            return {
                "verdict": "ABSTAIN", "cause": f"INTERNAL_ARITHMETIC_ERROR:{constant['id']}",
                "matched_rule": None, "execution_status": "COMPLETED",
                "env": values, "derived": {},
            }

    expressions = [p["predicate"] for p in definitions["preconditions"]]
    expressions += [d["expression"] for d in declarations if d["kind"] == "derived"]
    expressions += [r["predicate"] for r in ast["rules"]]
    operations = sum(_expression_cost(expr) for expr in expressions)
    if operations > MAX_EVALUATION_OPS:
        return {
            "verdict": "ABSTAIN", "cause": "RESOURCE_LIMIT:MAX_EVALUATION_OPS",
            "matched_rule": None, "execution_status": "RESOURCE_LIMIT_EXCEEDED",
            "env": values, "derived": {},
        }

    # Preconditions are intentionally ordered and evaluated before any
    # derived expression. A false precondition is an abstention, not a FAIL.
    for precondition in definitions["preconditions"]:
        try:
            passed = evaluate_expression(precondition["predicate"], values)
        except (ContractaError, KeyError, ZeroDivisionError, TypeError, ValueError):
            passed = None
        if passed is not True:
            return {
                "verdict": "ABSTAIN",
                "cause": f"PRECONDITION_FALSE:{precondition['id']}",
                "matched_rule": None, "execution_status": "COMPLETED",
                "env": values, "derived": {},
            }

    # Compute in canonical topological order; check declared ranges afterward
    # in original declaration order, as required by CLS-003.
    derived_values: dict[str, Any] = {}
    try:
        for declaration in derived_order:
            value = evaluate_expression(declaration["expression"], values)
            _check_value_size(value, declaration["id"])
            values[declaration["id"]] = value
            derived_values[declaration["id"]] = value
    except (ContractaError, KeyError, ZeroDivisionError, TypeError, ValueError):
        return {
            "verdict": "ABSTAIN", "cause": "INTERNAL_ARITHMETIC_ERROR",
            "matched_rule": None, "execution_status": "COMPLETED",
            "env": values, "derived": derived_values,
        }

    for declaration in declarations:
        if declaration["kind"] != "derived":
            continue
        low = _bound_fraction(declaration["min"])
        high = _bound_fraction(declaration["max"])
        if not _within(values[declaration["id"]], low, high):
            return {
                "verdict": "ABSTAIN",
                "cause": f"DERIVED_OUT_OF_RANGE:{declaration['id']}",
                "matched_rule": None, "execution_status": "COMPLETED",
                "env": values, "derived": derived_values,
            }

    # Rules are never reordered. The final unconditional else is guaranteed
    # by validate_ast; stop immediately at the first true predicate.
    for rule in ast["rules"]:
        try:
            matched = evaluate_expression(rule["predicate"], values)
        except (ContractaError, KeyError, ZeroDivisionError, TypeError, ValueError):
            return {
                "verdict": "ABSTAIN", "cause": "INTERNAL_ARITHMETIC_ERROR",
                "matched_rule": None, "execution_status": "COMPLETED",
                "env": values, "derived": derived_values,
            }
        if matched is True:
            return {
                "verdict": rule["verdict"],
                "cause": "RULE_MATCH",
                "matched_rule": rule["id"],
                "execution_status": "COMPLETED",
                "env": values,
                "derived": derived_values,
            }

    # Unreachable for a validated AST, retained as a defensive fail-closed path.
    return {
        "verdict": "ABSTAIN", "cause": "NO_MATCHING_RULE",
        "matched_rule": None, "execution_status": "COMPLETED",
        "env": values, "derived": derived_values,
    }
