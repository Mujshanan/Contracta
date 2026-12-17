# PYTHON-003 — Seeded Adversarial Evidence Tests

**Status:** Implemented; CI passed on the latest NaN-safe replay commit (45 total Python tests).

## Coverage

- Five fixed seeds: 101, 202, 303, 404, 505.
- Six modes: valid boundary payloads, Boolean poison, float poison, out-of-range scalar/array values, under-/over-length arrays, and missing/extra keys.
- Forty samples per seed/mode: 1,200 generated envelopes per sweep.
- Poison values include `True`, `False`, integer-valued floats, non-integer decimals, NaN, positive infinity, and negative infinity.
- Every generated envelope is evaluated twice; the complete Python result must be identical.
- Every adversarial mode must return ABSTAIN.
- Replay tests compare a NaN-safe normalized representation so NaN does not invalidate deterministic-sequence assertions.
- Canonical AST JSON round-trip preserves the current draft canonical byte representation.

## Important scope boundary

This is a seeded Python robustness sweep, not yet a Python/Lean differential test. The repository does not yet contain an independently executed Lean `evaluateWithBounds` oracle or shared cross-language fixtures. A Python mirror of Lean semantics would not provide independent differential evidence.

The older V2 harness uses a different AST and payload interface (`evidence.scalars`, `evidence.arrays`, and `evaluate_contract_with_gate`). It must remain a separate profile and cannot be imported directly into the 1.10 evaluator suite.

## Digest invalidation status

The supplied V2 digest-to-verdict test is a useful target, but the 1.10 evaluator does not yet verify `contract_ast_digest` against a finalized CTIS canonical AST digest, nor does it issue a sealed digest-bound execution record. Therefore, this test is not claimed as implemented for 1.10. The digest field is currently syntax-checked only. Final digest binding must wait for CTIS-001 canonical byte and digest rules to freeze.

## Test command

```sh
PYTHONPATH=src:python python -m unittest discover -s python/tests -p "test_*.py" -v
```

Latest passing run: [Contracta 1.10 Python kernel — run 50037721418](https://github.com/Mujshanan/Contracta/actions/runs/50037721418). The run executed all 45 discovered Python tests, including the 1,200-envelope seeded sweep. Passing this suite demonstrates only the tested Python draft behavior. It is not formal assurance, Lean parity, or a security certification.