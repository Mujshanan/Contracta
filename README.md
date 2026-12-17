# Contracta

**Contracta is a domain-specific language (DSL) for specifying, executing, and verifying contraction properties of mathematical and learned operators.**

It targets ML and numerical-computing workflows in which an operator, update rule, or iterative solver is claimed to be contractive on a declared domain.

## Architecture

Contracta has two layers:

1. **Contracta DSL:** high-level spaces, domains, operators, contraction claims, invariants, and iteration specifications.
2. **Contracta Core v1:** a restricted, deterministic contract/evidence IR shared across Lean 4, Rust (`contracta-core`), and Python (`contracta`).

The Core v1 wire contract is specified in [CONTRACTA_V1_SPEC.md](CONTRACTA_V1_SPEC.md). Machine-readable schemas live in [schemas/](schemas/), with shared semantic vectors in [fixtures/v1/](fixtures/v1/).

## Assurance outcomes

- **PASS:** every required obligation has adequate evidence at the declared assurance level.
- **FAIL:** a required obligation is demonstrably violated.
- **ABSTAIN:** evidence is missing, inconclusive, unsupported, or numerically unreliable.
- **OUT_OF_ENVELOPE:** evidence lies outside the trusted operating envelope.
- **INVALID_EVIDENCE:** evidence or its structure is invalid.

A finite numerical experiment is not a proof of a universal contraction claim. Empirical evidence must never be promoted to certified proof.

## Development status

Pre-alpha. Core v1 schemas and semantics are a draft for cross-language implementation agreement; they are not yet backed by complete Rust, Lean, or Python evaluators. The higher-level DSL syntax is also still evolving.

See [language design](docs/language-design.md), [semantics](docs/semantics.md), [verification obligations](docs/verification-obligations.md), the [error-handling contract](docs/error-handling.md), and the [fixed-point example](examples/fixed_point.contracta).

## Rust Core status

A first Rust crate is available at [rust/contracta-core](rust/contracta-core/). It currently provides:
- strict JSON deserialization into Contracta Core AST types;
- static validation for IDs, version, unique rule names, predicate limits, integer domains, contraction ratios, envelope bounds, and digest syntax;
- a golden-vector fixture loader and initial validator tests.

It does **not** yet implement canonical hashing, predicate evaluation, reuse decisions, or audit JSONL. The Rust crate has not yet been compiled or test-run in CI; treat it as an implementation draft until those checks pass.
