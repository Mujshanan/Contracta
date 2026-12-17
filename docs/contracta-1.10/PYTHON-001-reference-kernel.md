# Python 1.10 reference kernel — implementation note

**Status:** Early executable reference; not a complete evaluator or trusted verifier.

Implementation: `src/contracta/judgment_v110.py`

## Implemented

- Strict UTF-8 JSON decoding with duplicate-key rejection.
- Rejection of JSON floats, NaN/Infinity, BOM, null, non-NFC strings, and unsupported runtime values.
- Canonical compact JSON serialization for the currently defined JSON subset.
- Closed top-level AST validation and section-shape validation.
- Identifier, version-pair, integer-string, rational normalization, array-bound, and resource checks.
- Typed expression validation for arithmetic, exact numeric comparisons, rational transforms, and array aggregate references.
- Derived declaration type checking and dependency-cycle detection.
- Primitive evidence admission with exact key-set checking, scalar/array type checks, cardinality checks, and range checks.
- Exact integer and `fractions.Fraction` arithmetic for the implemented expression operators.
- GitHub Actions test workflow covering the 1.10 tests and existing Python SC-01 tests.

## Explicitly not implemented

- Contracta 1.10 surface-language parser.
- Full static range analyzer proving derived mathematical bounds.
- Evaluation of ordered preconditions and all derived declarations as a complete execution pipeline.
- First-match rule execution and sealed execution-record construction.
- CTIS-001 source/AST digest and signature-message protocol.
- Ed25519 verification, external signer authorization, or verifier-attestation signature verification.
- Runtime operation-budget enforcement and deterministic resource-exhaustion records.
- Cross-language Python/Rust conformance vectors or Lean proofs.

The module does not accept caller-supplied verifier gates as evidence. The evidence envelope is restricted to primitive declarations. A future verified-attestation API must verify signatures and trust policy before exposing any gate values to judgment evaluation.

## Run tests

From the repository root:

```bash
python -m pip install -e .
PYTHONPATH=src:python python -m unittest discover -s python/tests -p "test_*.py" -v
```

A passing CI run proves only that the committed tests pass. It does not establish complete 1.10 conformance or freeze readiness.
