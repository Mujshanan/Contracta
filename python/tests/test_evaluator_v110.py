import unittest
import sys
from pathlib import Path
from fractions import Fraction

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from contracta.judgment_v110 import ContractaError
from contracta.evaluator_v110 import evaluate_contract


def base_ast():
    return {
        "profile": "contracta.judgment",
        "language_version": [1, 10],
        "formatter_version": [1, 10],
        "contract_revision": "1",
        "definitions": {"constants": [], "preconditions": []},
        "identity": {"contract_id": "eval_sample"},
        "evidence": [
            {"kind": "scalar", "id": "income", "type": "Int", "min": "1", "max": "100",
             "provenance": "test"},
        ],
        "rules": [
            {"id": "high_income", "predicate": {"node": "Call", "op": "gt", "args": [
                {"node": "Ref", "name": "income"}, {"node": "Int", "value": "50"}
            ]}, "verdict": "PASS"},
            {"id": "default", "predicate": {"node": "Bool", "value": True},
             "verdict": "FAIL", "unconditional_else": True},
        ],
        "loop": {"max_steps": 1, "continue_on": "NONE"},
        "guarantees": [],
    }


def env(value):
    return {
        "profile": "contracta.evidence",
        "language_version": [1, 10],
        "contract_revision": "1",
        "contract_ast_digest": "sha256:" + "0" * 64,
        "payload": {"income": {"type": "Int", "value": str(value)}},
    }


class EvaluationPipelineTests(unittest.TestCase):
    def test_first_matching_rule_wins(self):
        result = evaluate_contract(base_ast(), env(75))
        self.assertEqual((result["verdict"], result["matched_rule"]), ("PASS", "high_income"))

    def test_final_else_is_reached(self):
        result = evaluate_contract(base_ast(), env(20))
        self.assertEqual((result["verdict"], result["matched_rule"]), ("FAIL", "default"))

    def test_false_precondition_abstains_before_rules(self):
        ast = base_ast()
        ast["definitions"]["preconditions"] = [{
            "id": "income_minimum",
            "predicate": {"node": "Call", "op": "gt", "args": [
                {"node": "Ref", "name": "income"}, {"node": "Int", "value": "30"}
            ]},
        }]
        result = evaluate_contract(ast, env(20))
        self.assertEqual(result["verdict"], "ABSTAIN")
        self.assertEqual(result["cause"], "PRECONDITION_FALSE:income_minimum")

    def test_derived_values_are_computed_before_rules(self):
        ast = base_ast()
        ast["evidence"].append({
            "kind": "derived", "id": "double_income", "type": "Int",
            "expression": {"node": "Call", "op": "mul", "args": [
                {"node": "Ref", "name": "income"}, {"node": "Int", "value": "2"}
            ]},
            "min": {"node": "Int", "value": "2"},
            "max": {"node": "Int", "value": "200"},
            "dependencies": ["income"],
        })
        ast["rules"][0]["predicate"] = {"node": "Call", "op": "gt", "args": [
            {"node": "Ref", "name": "double_income"}, {"node": "Int", "value": "100"}
        ]}
        result = evaluate_contract(ast, env(60))
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["env"]["double_income"], 120)

    def test_derived_range_violation_abstains(self):
        ast = base_ast()
        ast["evidence"].append({
            "kind": "derived", "id": "double_income", "type": "Int",
            "expression": {"node": "Call", "op": "mul", "args": [
                {"node": "Ref", "name": "income"}, {"node": "Int", "value": "2"}
            ]},
            "min": {"node": "Int", "value": "2"},
            "max": {"node": "Int", "value": "100"},
            "dependencies": ["income"],
        })
        result = evaluate_contract(ast, env(60))
        self.assertEqual(result["verdict"], "ABSTAIN")
        self.assertEqual(result["cause"], "DERIVED_OUT_OF_RANGE:double_income")

    def test_dependency_list_must_match_expression_references(self):
        ast = base_ast()
        ast["evidence"].append({
            "kind": "derived", "id": "double_income", "type": "Int",
            "expression": {"node": "Call", "op": "mul", "args": [
                {"node": "Ref", "name": "income"}, {"node": "Int", "value": "2"}
            ]},
            "min": {"node": "Int", "value": "2"},
            "max": {"node": "Int", "value": "200"},
            "dependencies": [],
        })
        with self.assertRaisesRegex(ContractaError, "DEPENDENCY_SET_MISMATCH"):
            evaluate_contract(ast, env(60))

    def test_precondition_cannot_depend_on_derived_value(self):
        ast = base_ast()
        ast["evidence"].append({
            "kind": "derived", "id": "double_income", "type": "Int",
            "expression": {"node": "Call", "op": "mul", "args": [
                {"node": "Ref", "name": "income"}, {"node": "Int", "value": "2"}
            ]},
            "min": {"node": "Int", "value": "2"},
            "max": {"node": "Int", "value": "200"},
            "dependencies": ["income"],
        })
        ast["definitions"]["preconditions"] = [{
            "id": "bad_order",
            "predicate": {"node": "Call", "op": "gt", "args": [
                {"node": "Ref", "name": "double_income"}, {"node": "Int", "value": "0"}
            ]},
        }]
        with self.assertRaisesRegex(ContractaError, "PRECONDITION_DEPENDS_ON_DERIVED"):
            evaluate_contract(ast, env(60))

    def test_evidence_failure_abstains(self):
        result = evaluate_contract(base_ast(), env(0))
        self.assertEqual(result["verdict"], "ABSTAIN")
        self.assertIn("OUT_OF_RANGE", result["cause"])


if __name__ == "__main__":
    unittest.main()
