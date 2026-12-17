import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from contracta.judgment_v110 import (
    ContractaError, canonical_json, strict_loads, validate_ast, validate_evidence, evaluate_expression,
)

def minimal_ast():
    return {
        "profile": "contracta.judgment",
        "language_version": [1, 10],
        "formatter_version": [1, 10],
        "contract_revision": "1",
        "definitions": {"constants": [], "preconditions": []},
        "identity": {"contract_id": "sample"},
        "evidence": [
            {"kind": "scalar", "id": "income", "type": "Int", "min": "1", "max": "100",
             "provenance": "bank_statement"},
            {"kind": "array", "id": "payments", "type": "Array<Int>", "element_min": "0",
             "element_max": "10", "min_count": 0, "max_count": 12, "provenance": "ledger"},
        ],
        "rules": [
            {"id": "allow", "predicate": {"node": "Bool", "value": False}, "verdict": "PASS"},
            {"id": "default", "predicate": {"node": "Bool", "value": True}, "verdict": "ABSTAIN",
             "unconditional_else": True},
        ],
        "loop": {"max_steps": 1, "continue_on": "NONE"},
        "guarantees": [],
    }

def envelope(payload):
    return {"profile": "contracta.evidence", "language_version": [1, 10],
            "contract_revision": "1", "contract_ast_digest": "sha256:" + "0" * 64,
            "payload": payload}

class StrictInputTests(unittest.TestCase):
    def test_duplicate_keys_rejected(self):
        with self.assertRaisesRegex(ContractaError, "DUPLICATE_JSON_KEY"):
            strict_loads('{"a":1,"a":2}')

    def test_float_rejected(self):
        with self.assertRaisesRegex(ContractaError, "FLOAT_FORBIDDEN"):
            strict_loads('{"a":1.0}')

    def test_null_rejected_by_canonicalizer(self):
        with self.assertRaisesRegex(ContractaError, "JSON_NULL_FORBIDDEN"):
            canonical_json({"a": None})

    def test_non_nfc_rejected(self):
        with self.assertRaisesRegex(ContractaError, "STRING_NOT_NFC"):
            canonical_json({"x": "e\u0301"})

class AstTests(unittest.TestCase):
    def test_valid_minimal_ast(self):
        validate_ast(minimal_ast())

    def test_unknown_top_level_field_rejected(self):
        ast = minimal_ast(); ast["surprise"] = True
        with self.assertRaisesRegex(ContractaError, "UNKNOWN_FIELDS"):
            validate_ast(ast)

    def test_numeric_comparison_predicate(self):
        ast = minimal_ast()
        ast["rules"][0]["predicate"] = {
            "node": "Call", "op": "gt",
            "args": [{"node": "Ref", "name": "income"}, {"node": "Int", "value": "40"}],
        }
        validate_ast(ast)

    def test_non_unconditional_final_rule_rejected(self):
        ast = minimal_ast(); ast["rules"][-1]["unconditional_else"] = False
        with self.assertRaisesRegex(ContractaError, "FINAL_RULE"):
            validate_ast(ast)

    def test_bool_not_int_text(self):
        ast = minimal_ast()
        ast["evidence"][0]["min"] = True
        with self.assertRaises(ContractaError):
            validate_ast(ast)

class EvidenceTests(unittest.TestCase):
    def test_valid_evidence(self):
        result = validate_evidence(minimal_ast(), envelope({
            "income": {"type": "Int", "value": "42"},
            "payments": {"type": "Array<Int>", "values": ["1", "2"]},
        }))
        self.assertEqual(result.values["income"], 42)
        self.assertEqual(result.values["payments"], (1, 2))

    def test_extra_caller_gate_rejected(self):
        with self.assertRaisesRegex(ContractaError, "EXTRA_EVIDENCE"):
            validate_evidence(minimal_ast(), envelope({
                "income": {"type": "Int", "value": "42"},
                "payments": {"type": "Array<Int>", "values": []},
                "docs_ok": {"type": "Int", "value": "1"},
            }))

    def test_boolean_evidence_rejected(self):
        with self.assertRaises(ContractaError):
            validate_evidence(minimal_ast(), envelope({
                "income": {"type": "Int", "value": True},
                "payments": {"type": "Array<Int>", "values": []},
            }))

    def test_exact_percent_evaluation(self):
        expr = {"node": "Call", "op": "percent", "args": [
            {"node": "Int", "value": "1"}, {"node": "Int", "value": "3"}
        ]}
        from fractions import Fraction
        self.assertEqual(evaluate_expression(expr, {}), Fraction(100, 3))

    def test_array_count_checked(self):
        with self.assertRaisesRegex(ContractaError, "BAD_COUNT"):
            validate_evidence(minimal_ast(), envelope({
                "income": {"type": "Int", "value": "42"},
                "payments": {"type": "Array<Int>", "values": ["1"] * 13},
            }))

if __name__ == "__main__":
    unittest.main()
