"""Independent first-match verdict recalculation for Contracta v2."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from contracta_execution_log import ExecutionLogError, verify_execution_log
from contracta_execution_sources import VerifiedEvidenceBundle
from contracta_v2 import VerifiedContract

@dataclass(frozen=True)
class RecalculatedVerdict:
    step_index: int
    verdict: str
    selected_clause: str

def _reject(code: str, message: str) -> None:
    raise ExecutionLogError(code, message)

def _compare(actual: int, operator: str, expected: int) -> bool:
    ops = {"<": actual < expected, "<=": actual <= expected, "==": actual == expected, ">=": actual >= expected, ">": actual > expected}
    if operator not in ops: _reject("EVAL_CONTRACT", "unsupported comparison operator")
    return ops[operator]

def _validated_evidence(ast: Mapping[str, Any], claims: Iterable[Mapping[str, Any]], digest: str, run_id: str, now: int) -> dict[str, int]:
    declarations = {x["field_id"]: x for x in ast["evidence"]}
    values: dict[str, int] = {}
    for claim in claims:
        field = claim.get("evidence_id")
        if type(field) is not str or field not in declarations: _reject("EVAL_EVIDENCE_BINDING", "claim does not identify a declared field")
        if field in values: _reject("EVAL_EVIDENCE_BINDING", "duplicate claim for evidence field")
        spec = declarations[field]
        if claim.get("contract_digest") != digest or claim.get("run_id") != run_id or claim.get("source_id") != spec["source_id"] or claim.get("unit") != spec["unit"]:
            _reject("EVAL_EVIDENCE_BINDING", "claim does not match contract, source, or unit binding")
        if claim.get("uncertainty_decimal") != "0": _reject("EVAL_EVIDENCE_UNCERTAINTY", "nat/exact evidence requires zero uncertainty")
        raw = claim.get("value_decimal")
        if type(raw) is not str or not raw.isascii() or not raw.isdigit() or (len(raw) > 1 and raw[0] == "0"):
            _reject("EVAL_EVIDENCE_ENCODING", "nat evidence must be a canonical nonnegative integer")
        value = int(raw)
        if not spec["lower"] <= value <= spec["upper"]: _reject("EVAL_EVIDENCE_RANGE", "value is outside inclusive contract bounds")
        measured = claim.get("measured_at_unix")
        if type(measured) is not int or measured < 0: _reject("EVAL_EVIDENCE_FRESHNESS", "invalid measurement time")
        age_ms = (now - measured) * 1000
        if age_ms < 0 or age_ms > spec["freshness_ms"]: _reject("EVAL_EVIDENCE_FRESHNESS", "measurement exceeds contract freshness limit")
        values[field] = value
    return values

def evaluate_first_match(ast: Mapping[str, Any], values: Mapping[str, int]) -> tuple[str, str]:
    for rule in ast["rules"]:
        condition = rule["condition"]
        if condition["kind"] == "default": return "ABSTAIN", rule["clause_id"]
        if condition["kind"] != "compare": _reject("EVAL_CONTRACT", "unsupported condition kind")
        field = condition["field_id"]
        if field not in values: return "ABSTAIN", rule["clause_id"]
        if _compare(values[field], condition["operator"], condition["value"]): return rule["verdict"], rule["clause_id"]
    _reject("EVAL_CONTRACT", "contract has no reachable default clause")

def recalculate_execution_log(raw_log: bytes, verified_contract: VerifiedContract, verified_evidence: VerifiedEvidenceBundle, *, now_unix: int, expected_evaluator_semantic_version: str) -> list[RecalculatedVerdict]:
    """Recompute each logged decision from a signature-verified contract and verified source claims."""
    if not isinstance(verified_contract, VerifiedContract): _reject("EVAL_CONTRACT_TRUST", "VerifiedContract required")
    if type(verified_evidence) is not VerifiedEvidenceBundle: _reject("EVAL_EVIDENCE_TRUST", "verifier-issued VerifiedEvidenceBundle required")
    closures = verify_execution_log(raw_log)
    ast = verified_contract.ast
    if ast.get("protocol") != "contracta" or ast.get("version") != 2: _reject("EVAL_CONTRACT", "unsupported AST")
    if type(now_unix) is not int or now_unix < 0: _reject("EVAL_EVIDENCE_FRESHNESS", "trusted time must be nonnegative")
    if type(expected_evaluator_semantic_version) is not str or not expected_evaluator_semantic_version: _reject("EVAL_EVALUATOR_POLICY", "an externally pinned evaluator semantic version is required")
    import json
    rows = [json.loads(line) for line in raw_log.decode("ascii")[:-1].split("\n")]
    if not rows: _reject("EVAL_LOG_BINDING", "execution log is empty")
    run_id = rows[0]["run_id"]
    if any(row["run_id"] != run_id for row in rows): _reject("EVAL_LOG_BINDING", "execution log contains multiple run identities")
    for row in rows:
        if row["evaluator_semantic_version"] != expected_evaluator_semantic_version: _reject("EVAL_EVALUATOR_POLICY", "execution log evaluator version differs from external verifier policy")
        if row["contract_digest"] != verified_contract.digest: _reject("EVAL_LOG_BINDING", "execution log contains a different contract digest")
    if any(row["evidence_digest"] != rows[0]["evidence_digest"] or row["source_attestations"] != rows[0]["source_attestations"] for row in rows):
        _reject("EVAL_LOG_BINDING", "execution records disagree on the run evidence bundle")
    if verified_evidence["run_id"] != run_id or verified_evidence["contract_digest"] != verified_contract.digest: _reject("EVAL_EVIDENCE_BINDING", "verified evidence bundle belongs to another run or contract")
    if verified_evidence["evidence_digest"] != rows[0]["evidence_digest"] or verified_evidence["source_attestation_digests"] != rows[0]["source_attestations"]: _reject("EVAL_EVIDENCE_BINDING", "verified evidence bundle does not match the execution log")
    values = _validated_evidence(ast, verified_evidence["source_claims"], verified_contract.digest, run_id, now_unix)
    results = []
    for index, row in enumerate(rows):
        verdict, clause = evaluate_first_match(ast, values)
        if row["step_index"] != index or row["contract_digest"] != verified_contract.digest: _reject("EVAL_LOG_BINDING", "record is not bound to verified contract or sequence")
        if row["verdict"] != verdict or row["selected_clause"] != clause: _reject("VERDICT_MISMATCH", "recorded verdict or clause differs from independent recalculation")
        results.append(RecalculatedVerdict(index, verdict, clause))
    if len(closures) != len(results): _reject("EVAL_LOG_BINDING", "log record count changed during verification")
    return results
