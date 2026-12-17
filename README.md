# Contracta

**Contracta is a domain-specific language (DSL) for specifying, executing, and verifying contraction properties of mathematical and learned operators.**

It targets ML and numerical-computing workflows in which an operator, update rule, or iterative solver is claimed to be contractive on a declared domain.

## Architecture

Contracta has two layers:

1. **Contracta DSL:** high-level spaces, domains, operators, contraction claims, invariants, and iteration specifications.
2. **Contracta Core v1:** a restricted, deterministic contract/evidence IR shared across Lean 4, Rust (`contracta-core`), and Python (`contracta`).

The Core v1 wire contract is specified in [CONTRACTA_V1_SPEC.md](CONTRACTA_V1_SPEC.md). Machine-readable schemas live in [schemas/](schemas/), with shared semantic vectors in [fixtures/v1/](fixtures/v1/).

## Assurance outcomes

Core v1 retains its existing outcomes: PASS, FAIL, ABSTAIN, OUT_OF_ENVELOPE, and INVALID_EVIDENCE. Contracta v2 is a separate experimental profile with three runtime verdicts (PASS, FAIL, ABSTAIN) and an independent assurance grade. Neither profile silently reinterprets the other.

A finite numerical experiment is not a proof of a universal contraction claim. Empirical evidence must never be promoted to certified proof.

## Development status

Pre-alpha. Core v1 schemas and semantics are a draft for cross-language implementation agreement. The Rust Core has a compiling parser, static validator, and initial evaluator. A separate Python SC-01 reference implements a five-section signed-contract parser, canonical AST digest, Ed25519 signing, and verification against an independently pinned fingerprint. This is not yet the complete Python Core evaluator. Lean proofs and the signed execution-chain protocol remain future milestones. The higher-level DSL syntax is also still evolving.

The proposed authorization and trust boundaries are documented in [the Contracta trust model and SC-01 protocol](docs/trust-model-and-sc01-protocol-v1.md). This document is a design proposal; it does not upgrade the experimental implementation to a normative or fully conforming protocol. The implementation choices and unresolved compatibility constraints are recorded in the [SC-01 protocol decision record](docs/sc01-protocol-decisions-v1.md).

## Contracta v2 foundation

The v2 work is isolated from Core v1 and SC-01 v1:

- [Contracta v2 protocol draft](docs/contracta-v2-protocol-draft.md)
- [Candidate ASCII text grammar v1](docs/contracta-v2-grammar-v1.md)
- [Candidate semantic AST v1](docs/contracta-v2-ast-v1.md)
- [Foundational experiment plan A-D](docs/contracta-v2-experiment-plan.md)
- [Permanent parser attack catalog](fixtures/v2/parser-attack-catalog.json)
- [v2 signed golden source, manifest, AST, and digest vectors](fixtures/v2/golden/)
- [v2 verdict and assurance-grade schema](schemas/verdict-v2.schema.json)

A1-A3 have candidate grammar/AST documents and a signed synthetic golden vector. A first Python v2 parser now implements strict ASCII parsing, typed AST construction, canonical serialization, manifest/core-digest binding, optional manifest-artifact verification, external trust-pin checking, and Ed25519 signature verification. It is exercised by Python golden/adversarial tests. Rust now independently parses the same v2 grammar and verifies the same signed golden vectors. A candidate execution-record profile has independent Python/Rust hash-chain verifiers and shared positive/negative fixtures. A signed terminal-checkpoint profile binds run and contract identity, record count, final sequence index, and final closure digest. AT-30 adds a signed run-authorization record, external evaluator-version allowlisting, and independent authorizer/attestor trust pins; Python and Rust verify the authorization, record bindings, and separately signed checkpoint using shared vectors. The authorizer and execution-attestor keys must be distinct. This authenticates the declared run and committed log prefix, but cannot prove evaluator correctness, source truth, or that the signer recorded every event that should have been logged. AT-31 adds signed source-attestation envelopes, external source-key and measurement policies, nonce/freshness checks, and deterministic evidence-bundle binding; Python and Rust verify the same vectors. Signatures authenticate source statements, not physical truth. AT-32 now includes a Rust SQLite nonce ledger with atomic batch consumption, source-scoped unique nonce hashes, persistence across restarts, and concurrency/rollback tests; a typed verifier entry point consumes the ledger before issuing its capability. The `contracta-verifier` Rust worker loads trust pins and source policies from a separate canonical config file, uses OS time, invokes durable nonce consumption, and recalculates verdicts without accepting trust policy from request payloads. Linux service mode exposes a Unix-domain socket, checks kernel peer UIDs against a configured allowlist, issues source-bound expiring one-time challenges, and bounds concurrent requests, request size, outstanding challenges, and connection timeouts. It must run under a dedicated OS identity with protected config/ledger paths; the binary alone is not a security boundary. See [AT-32 Rust verifier worker and nonce-ledger deployment](docs/at32-rust-verifier-worker.md). These profiles remain experimental pending normative review, key lifecycle policy, trusted timestamping, calibration-chain validation, broader parser-attack coverage, evaluator implementation, deployment hardening, and Lean correspondence. AT-32 adds independent first-match verdict recalculation in Python and Rust. The secure API requires a verifier-issued `VerifiedEvidenceBundle`; Rust keeps its fields private, while Python uses a type guard that prevents accidental misuse but is not a security boundary against hostile code executing in the same interpreter. Both implementations bind the verified run ID, contract digest, evidence digest and exact source-attestation digest list to the execution log, require an externally pinned evaluator semantic version, check exact nat values, inclusive bounds and freshness, and compare every logged verdict and deciding clause against the signed AST semantics. The shared `independent-verdict-vectors.json` catalogue covers run, contract, evidence-digest and source-attestation-set mismatches in both languages, plus oversized natural-number vectors that require Python and Rust to return the same `EVAL_EVIDENCE_RANGE` category. A deterministic test-only signed contract now exercises positive source-verifier-to-recalculation conformance across PASS, FAIL and ABSTAIN in both languages, including separate source, run-authorizer, and terminal-checkpoint keys. The shared harness constructs the signed envelopes in each language from fixed test-only seeds; these seeds are not production credentials. These profiles remain experimental; they do not establish measurement truth or prove engineering assumptions.

## Rust Core status

A first Rust crate is available at [rust/contracta-core](rust/contracta-core/). It currently provides:
- strict JSON deserialization into Contracta Core AST types, including duplicate-key rejection;
- typed input errors, static validation for identifiers, version, rule names, predicate limits, arbitrary-precision integer domains, contraction ratios, envelope bounds, and digest syntax;
- a fail-closed evaluator for all v1 predicate variants, strong-Kleene UNKNOWN handling, verdict aggregation, and trusted evidence preflight short-circuiting;
- initial evaluator/error-handling tests and a GitHub Actions workflow for formatting and tests.

The Rust Core still lacks canonical hashing, cache/reuse decisions, and structured JSONL audit output. Python SC-01 provides canonical hashing and signed-contract verification as a separate reference profile. See [the SC-01 specification](docs/signed-contract-v1.md), [the unsigned sample](experiments/sc01/bar-step-check.contracta), and [the signed test vector](experiments/sc01/bar-step-check.signed.contracta). The adjacent fingerprint is for tests only, not a production trust channel. SC-01 does not yet implement Core v1 evaluation, the hash-chained execution log, or Lean proofs. GitHub Actions run [#4](https://github.com/Mujshanan/Contracta/actions/runs/49983932946) passed: formatting verification, compilation, and all 9 tests (7 evaluator/error tests and 2 golden-vector tests). The workflow currently formats sources in its runner before checking formatting and testing; this does not automatically commit formatting changes back to the repository.
