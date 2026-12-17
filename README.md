# Contracta

**Contracta is a domain-specific language (DSL) for specifying, executing, and verifying contraction properties of mathematical and learned operators.**

It targets ML and numerical-computing workflows in which an operator, update rule, or iterative solver is claimed to be contractive on a declared domain.

## Architecture

Contracta has two layers:

1. **Contracta DSL:** high-level spaces, domains, operators, contraction claims, invariants, and iteration specifications.
2. **Contracta Core v1:** a restricted, deterministic contract/evidence IR shared across Lean 4, Rust (`contracta-core`), and Python (`contracta`).

The Core v1 wire contract is specified in [CONTRACTA_V1_SPEC.md](CONTRACTA_V1_SPEC.md). Machine-readable schemas live in [schemas/](schemas/), with shared semantic vectors in [fixtures/v1/](fixtures/v1/).

### Contracta Judgment Language 1.10

A separate signed judgment-language profile is now being specified in [docs/contracta-1.10/](docs/contracta-1.10/). It introduces a six-section legal surface, canonical typed AST, bounded arrays, exact rational evaluation, first-match judgments, and source/semantic identity separation. Draft machine-readable AST, primitive evidence-envelope, and verifier-attestation schemas are published in [docs/contracta-1.10/schemas/](docs/contracta-1.10/schemas/); they are not frozen.

This profile is **draft and not yet frozen**. Its first Python validation kernel is in `src/contracta/judgment_v110.py`, with scope and limitations documented in [PYTHON-001](docs/contracta-1.10/PYTHON-001-reference-kernel.md). An initial ordered evaluator is in `src/contracta/evaluator_v110.py` ([PYTHON-002](docs/contracta-1.10/PYTHON-002-evaluation-pipeline.md)); seeded adversarial envelope tests exercise 1,200 generated cases across six modes ([PYTHON-003](docs/contracta-1.10/PYTHON-003-seeded-adversarial-tests.md)). The latest 1.10 Python CI run passed all 50 discovered tests, including 1,200 seeded adversarial evidence cases and CTIS-001A signature/digest invalidation tests. The canonical identity primitives are in `src/contracta/identity_v110.py`; their current scope and limitations are recorded in [CT-01 / CT-02 systems evidence](docs/contracta-1.10/CT-01-CT-02-systems-evidence.md). This is not yet Python/Lean differential parity: the independent Lean evaluator, theorem exporter/proof-artifact verifier, source/trailer parser boundary, and sealed execution-record verification remain open. It is intentionally namespaced separately from Contracta Core Wire v1 and experimental SC-01. Their verdict aggregation, evidence models, canonicalization profiles, and evaluation semantics are not interchangeable. See [CLS-004 versioning and compatibility](docs/contracta-1.10/CLS-004-versioning-and-compatibility.md).

## Assurance outcomes

- **PASS:** every required obligation has adequate evidence at the declared assurance level.
- **FAIL:** a required obligation is demonstrably violated.
- **ABSTAIN:** evidence is missing, inconclusive, unsupported, or numerically unreliable.
- **OUT_OF_ENVELOPE:** evidence lies outside the trusted operating envelope.
- **INVALID_EVIDENCE:** evidence or its structure is invalid.

A finite numerical experiment is not a proof of a universal contraction claim. Empirical evidence must never be promoted to certified proof.

## Development status

Pre-alpha. Core v1 schemas and semantics are a draft for cross-language implementation agreement. The Rust Core has a compiling parser, static validator, and initial evaluator. A separate Python SC-01 reference now implements the five-section signed-contract parser, canonical AST digest, Ed25519 signing, and verification against an independently pinned fingerprint. This is not yet the complete Python Core evaluator. Lean proofs and the signed execution-chain protocol remain future milestones. The higher-level DSL syntax is also still evolving.

The proposed authorization and trust boundaries are documented in [the Contracta trust model and SC-01 protocol](docs/trust-model-and-sc01-protocol-v1.md). This document is a design proposal; it does not upgrade the experimental implementation to a normative or fully conforming protocol. The implementation choices and unresolved compatibility constraints are recorded in the [SC-01 protocol decision record](docs/sc01-protocol-decisions-v1.md).

See [language design](docs/language-design.md), [semantics](docs/semantics.md), [verification obligations](docs/verification-obligations.md), the [error-handling contract](docs/error-handling.md), and the [fixed-point example](examples/fixed_point.contracta).

## Rust Core status

A first Rust crate is available at [rust/contracta-core](rust/contracta-core/). It currently provides:
- strict JSON deserialization into Contracta Core AST types, including duplicate-key rejection;
- typed input errors, static validation for identifiers, version, rule names, predicate limits, arbitrary-precision integer domains, contraction ratios, envelope bounds, and digest syntax;
- a fail-closed evaluator for all v1 predicate variants, strong-Kleene UNKNOWN handling, verdict aggregation, and trusted evidence preflight short-circuiting;
- initial evaluator/error-handling tests and a GitHub Actions workflow for formatting and tests.

The Rust Core still lacks canonical hashing, cache/reuse decisions, and structured JSONL audit output. Python SC-01 provides canonical hashing and signed-contract verification as a separate reference profile. See [the SC-01 specification](docs/signed-contract-v1.md), [the unsigned sample](experiments/sc01/bar-step-check.contracta), and [the signed test vector](experiments/sc01/bar-step-check.signed.contracta). The adjacent fingerprint is for tests only, not a production trust channel. SC-01 does not yet implement Core v1 evaluation, the hash-chained execution log, or Lean proofs. GitHub Actions run [#4](https://github.com/Mujshanan/Contracta/actions/runs/49983932946) passed: formatting verification, compilation, and all 9 tests (7 evaluator/error tests and 2 golden-vector tests). The workflow currently formats sources in its runner before checking formatting and testing; this does not automatically commit formatting changes back to the repository.
