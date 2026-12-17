# Contracta

**Contracta is a domain-specific language (DSL) for specifying, executing, and verifying contraction properties of mathematical and learned operators.**

It targets ML and numerical-computing workflows in which an operator, update rule, or iterative solver is claimed to be contractive on a declared domain.

## Initial scope

- Metric spaces and admissible domains.
- Deterministic and learned operators.
- Global and domain-restricted contraction claims.
- Invariant-domain obligations.
- Fixed-point iteration specifications.
- Explicit verification methods and fail-closed verdicts.

The first milestone is a language specification and Python reference tooling. Lean may later serve as a formal proof backend for selected obligations. Rust is not a prerequisite.

## Assurance outcomes

- **PASS:** every required obligation has adequate evidence at the declared assurance level.
- **FAIL:** a required obligation is demonstrably violated.
- **ABSTAIN:** evidence is missing, inconclusive, unsupported, or numerically unreliable.

A finite numerical experiment is not a proof of a universal contraction claim. Empirical evidence must never be promoted to certified proof.

## Project status

Pre-alpha. The v0.1 syntax and semantics are proposed, not stable. See [language design](docs/language-design.md), [semantics](docs/semantics.md), [verification obligations](docs/verification-obligations.md), and the [fixed-point example](examples/fixed_point.contracta).
