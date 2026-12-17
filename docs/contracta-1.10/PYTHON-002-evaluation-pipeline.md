# PYTHON-002 — Contracta 1.10 Evaluation Pipeline

**Status:** Initial executable draft; not a complete conforming evaluator.

## Implemented

- Compose mandatory AST validation with primitive evidence admission.
- Return ABSTAIN for evidence-envelope admission failures.
- Evaluate declared preconditions in order before derived expressions.
- Reject preconditions that reference derived declarations, since those values do not exist at the precondition phase.
- Require each derived declaration's dependency list to equal the references in its expression.
- Compute derived declarations in deterministic topological order; independent declarations use lexical identifier order.
- Check derived ranges in original declaration order after computation.
- Evaluate rules in textual order and stop at the first matching predicate.
- Return a separate execution status field and stable primary cause for implemented failure paths.
- Apply a conservative static expression-operation count and runtime integer/rational bit-size checks.

## Deliberate limitations

- This is not yet a complete 1.10 evaluator. Signatures, signer authorization, verifier attestations, evidence freshness/provenance, canonical digest binding, operation-by-operation runtime metering, execution-record sealing, and source parsing are not implemented here.
- The current AST validator's constant/precondition symbol model still needs a dedicated specification and implementation pass. Constants are evaluated only where the current AST type checker permits their references.
- The operation budget is a static expression-cost bound, not a fully metered interpreter budget.
- The current derived-bound check validates declared bounds against computed values at runtime; it does not prove that the declared interval encloses every mathematically valid input.
- The current evaluator does not establish Python/Lean equivalence or cross-language conformance.

## Semantics preserved

The implementation follows CLS-003's phase order for primitive evidence, preconditions, derived values, derived range checks, and first-match rules. Invalid ASTs raise ContractaError (REJECT/no judgment). Evidence or execution-stage failures return ABSTAIN. No evaluator result authenticates the source of a measurement.

## Tests

Run:

```sh
PYTHONPATH=src:python python -m unittest discover -s python/tests -p "test_*.py" -v
```

Latest recorded CI run: [run 50036945118](https://github.com/Mujshanan/Contracta/actions/runs/50036945118) — 42 tests passed. This establishes only the tested behavior of this Python draft. It is not a conformance or security certification.