"""Seeded adversarial evidence-envelope tests for Contracta 1.10.

This suite tests the Python 1.10 admission/evaluation boundary. It does not
claim Lean differential parity: an independent Lean executable oracle and
shared frozen fixtures are not yet wired into this repository.
"""
from __future__ import annotations

import copy
import random
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from contracta.evaluator_v110 import evaluate_contract
from contracta.judgment_v110 import ContractaError, canonical_json, validate_ast


def adversarial_ast() -> dict[str, Any]:
    return {
        "profile": "contracta.judgment",
        "language_version": [1, 10],
        "formatter_version": [1, 10],
        "contract_revision": "1",
        "definitions": {"constants": [], "preconditions": []},
        "identity": {"contract_id": "seeded_fuzz"},
        "evidence": [
            {"kind": "scalar", "id": "base", "type": "Int", "min": "1", "max": "100",
             "provenance": "test"},
            {"kind": "array", "id": "samples", "type": "Array<Int>",
             "element_min": "0", "element_max": "100", "min_count": 1, "max_count": 4,
             "provenance": "test"},
            {"kind": "derived", "id": "total", "type": "Int",
             "expression": {"node": "Call", "op": "sum", "args": [
                 {"node": "Ref", "name": "samples"}
             ]},
             "min": {"node": "Int", "value": "0"},
             "max": {"node": "Int", "value": "400"},
             "dependencies": ["samples"]},
        ],
        "rules": [
            {"id": "high_total", "predicate": {"node": "Call", "op": "gt", "args": [
                {"node": "Ref", "name": "total"}, {"node": "Int", "value": "100"}
            ]}, "verdict": "PASS"},
            {"id": "default", "predicate": {"node": "Bool", "value": True},
             "verdict": "FAIL", "unconditional_else": True},
        ],
        "loop": {"max_steps": 1, "continue_on": "NONE"},
        "guarantees": [],
    }


def evidence_envelope(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "profile": "contracta.evidence",
        "language_version": [1, 10],
        "contract_revision": "1",
        # The 1.10 digest-binding check is not implemented yet. This is a
        # syntactically valid placeholder, not an authenticated AST binding.
        "contract_ast_digest": "sha256:" + "0" * 64,
        "payload": payload,
    }


def generate_adversarial_payload(
    rng: random.Random,
    ast: dict[str, Any],
    mode: str,
) -> dict[str, Any]:
    """Generate one deterministic payload for a 1.10 AST."""
    declarations = ast["evidence"]
    scalars = {d["id"]: d for d in declarations if d["kind"] == "scalar"}
    arrays = {d["id"]: d for d in declarations if d["kind"] == "array"}

    payload: dict[str, Any] = {}
    for name, spec in scalars.items():
        low, high = int(spec["min"]), int(spec["max"])
        payload[name] = {"type": "Int", "value": str(rng.choice(
            [low, high, (low + high) // 2]
        ))}
    for name, spec in arrays.items():
        low, high = int(spec["element_min"]), int(spec["element_max"])
        min_count, max_count = spec["min_count"], spec["max_count"]
        count = rng.choice(sorted({min_count, max_count, max(min_count, min(max_count, 2))}))
        payload[name] = {
            "type": "Array<Int>",
            "values": [str(rng.choice([low, high, (low + high) // 2])) for _ in range(count)],
        }

    if mode == "valid_boundary":
        return payload

    if mode == "bool_poison":
        target = rng.choice(list(scalars) + list(arrays))
        if target in scalars:
            payload[target]["value"] = rng.choice([True, False])
        else:
            values = payload[target]["values"]
            values[rng.randrange(len(values))] = rng.choice([True, False])
        return payload

    if mode == "float_poison":
        poison = rng.choice([float("nan"), float("inf"), float("-inf"),
                             0.0, 1.0, 1.5, -0.25, 1_000_000_000.5])
        target = rng.choice(list(scalars) + list(arrays))
        if target in scalars:
            payload[target]["value"] = poison
        else:
            values = payload[target]["values"]
            values[rng.randrange(len(values))] = poison
        return payload

    if mode == "out_of_range":
        target = rng.choice(list(scalars) + list(arrays))
        if target in scalars:
            spec = scalars[target]
            payload[target]["value"] = str(int(spec["max"]) + 1)
        else:
            spec = arrays[target]
            payload[target]["values"][0] = str(int(spec["element_max"]) + 1)
        return payload

    if mode == "array_length":
        target = rng.choice(list(arrays))
        spec = arrays[target]
        if rng.random() < 0.5 and spec["min_count"] > 0:
            payload[target]["values"] = []
        else:
            payload[target]["values"] = [str(spec["element_min"])] * (spec["max_count"] + 1)
        return payload

    if mode == "key_mutation":
        if rng.random() < 0.5:
            target = rng.choice(list(payload))
            del payload[target]
        else:
            payload["unregistered_field"] = {"type": "Int", "value": "1"}
        return payload

    raise ValueError(f"Unknown payload mode: {mode!r}")


def stable_payload(value: Any) -> Any:
    if isinstance(value, float):
        if value != value:
            return ("float", "nan")
        if value == float("inf"):
            return ("float", "+inf")
        if value == float("-inf"):
            return ("float", "-inf")
        return ("float", value.hex())
    if isinstance(value, dict):
        return tuple((key, stable_payload(item)) for key, item in sorted(value.items()))
    if isinstance(value, list):
        return tuple(stable_payload(item) for item in value)
    return value


class SeededAdversarialEnvelopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ast = adversarial_ast()
        validate_ast(self.ast)

    def test_seeded_deterministic_adversarial_sweep(self) -> None:
        seeds = [101, 202, 303, 404, 505]
        modes = ["valid_boundary", "bool_poison", "float_poison",
                 "out_of_range", "array_length", "key_mutation"]
        samples_per_mode = 40
        poisoned_modes = set(modes) - {"valid_boundary"}
        tested = 0

        for seed in seeds:
            rng = random.Random(seed)
            for mode in modes:
                for step in range(samples_per_mode):
                    with self.subTest(seed=seed, mode=mode, step=step):
                        raw_payload = generate_adversarial_payload(rng, self.ast, mode)
                        envelope = evidence_envelope(copy.deepcopy(raw_payload))
                        first = evaluate_contract(self.ast, envelope)
                        second = evaluate_contract(self.ast, envelope)

                        self.assertEqual(first, second, "same input must produce same Python result")
                        self.assertIn(first["verdict"], {"PASS", "FAIL", "ABSTAIN"})
                        if mode in poisoned_modes:
                            self.assertEqual(first["verdict"], "ABSTAIN")
                        tested += 1

        self.assertEqual(tested, len(seeds) * len(modes) * samples_per_mode)

    def test_seed_replay_recreates_identical_payload_sequence(self) -> None:
        def sequence(seed: int) -> list[tuple[str, dict[str, Any]]]:
            rng = random.Random(seed)
            return [
                (mode, stable_payload(generate_adversarial_payload(rng, self.ast, mode)))
                for mode in ("valid_boundary", "bool_poison", "float_poison",
                             "out_of_range", "array_length", "key_mutation")
                for _ in range(20)
            ]

        self.assertEqual(sequence(303), sequence(303))
        self.assertNotEqual(sequence(303), sequence(404))

    def test_canonical_ast_bytes_survive_json_round_trip(self) -> None:
        import json
        encoded = canonical_json(self.ast)
        decoded = json.loads(encoded.decode("utf-8"))
        self.assertEqual(canonical_json(decoded), encoded)


if __name__ == "__main__":
    unittest.main()
