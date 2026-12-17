# Contracta v2 Foundational Experiment Plan

**Branch:** `v2-foundation/protocol-and-conformance`  
**Status:** planned gates; not a claim that the experiments have passed.

## Preservation constraints

- Do not modify Core Wire v1 semantics or schemas.
- Do not rewrite or replace the experimental SC-01 v1 parser and signed fixtures.
- Treat SC-01 as an authorization prototype, not the v2 normative parser.
- The v2 text grammar compiles to a versioned semantic AST; no second evaluator is permitted.
- Python and Rust share fixtures. Lean models the same AST and semantics.
- Do not claim formal verification until executable/formal correspondence is established.

## Experiment A — Canonical contract

**A1–A3 draft artifacts now exist on this branch:** candidate grammar, typed AST semantics, parser attack catalog, and one signed golden source/manifest/AST vector. They are design/conformance fixtures only; no parser implementation or cross-language parity has yet been demonstrated.

Deliver:
- frozen ASCII-only grammar;
- typed AST and canonical serialization;
- domain-separated contract-core, examination-manifest, and final-contract digests;
- strict trailer and independently pinned Ed25519 verification;
- permanent parser attack corpus and accepted golden vectors.

Acceptance:
1. Empty, oversized, overlong-line, mixed-ending, trailing-space, hidden/control, bidi, non-ASCII, duplicate, nested, out-of-order, after-end, malformed-trailer, and section-seal mutations reject with stable error classes.
2. Every accepted fixture has exactly one AST and canonical byte sequence.
3. Python and Rust accept/reject the same corpus.
4. Python and Rust emit byte-identical canonical AST bytes and digests.
5. Signing APIs parse and validate input; no public AST-signing bypass.
6. Verification requires a fingerprint supplied independently of the signed file.
7. Verified semantic state is immutable or revalidated from owned canonical bytes.

## Experiment B — Three-verdict evaluator

Deliver:
- PASS / FAIL / ABSTAIN only;
- first-match rule semantics and mandatory default;
- typed quantities and versioned unit registry;
- deterministic evidence preflight;
- exact arithmetic and explicit uncertainty behavior.

Acceptance:
1. Every valid input yields exactly one verdict.
2. No missing, invalid, out-of-envelope, stale, or unknown evidence can produce PASS.
3. Every PASS identifies its deciding clause and evidence dependencies.
4. Python and Rust agree on all shared vectors.
5. Rule order changes are reflected only where first-match semantics says they should.
6. No runtime model, network call, dynamic code, or external callback.

## Experiment C — Lean 4 correspondence

Deliver:
- formal AST and evaluator;
- totality, determinism, first-match, safety, reachability and PASS-justification theorems;
- explicitly stated monotonicity properties;
- a correspondence argument connecting executable evaluation to formal semantics.

Acceptance:
1. Theorems compile in the pinned Lean/Mathlib environment.
2. Golden fixtures are evaluated by both formal and executable semantics.
3. No unsupported syntax or semantic branch is silently outside the formal model.
4. Human examples remain finite tests, not claims of general proof.

## Experiment D — Sealed provenance

Deliver:
- append-only hash-linked run records;
- separate execution-attestation key role;
- signed terminal checkpoint;
- replay, truncation, reordering, deletion, substitution and revocation handling.

Acceptance:
1. Any altered record changes the recomputed closure.
2. Missing, duplicated, reordered or post-terminal steps reject.
3. A checkpoint count/final-closure mismatch rejects.
4. Contract, evaluator, run and evidence identities are bound.
5. Historical records remain immutable; signed suspension/revocation events alter future reliance only.

## Deferred experiments

- Attention examination and commit-reveal seed protocol.
- Witness selection, sampling, compensation, deterrence and proper-scoring-rule forecasts.
- Tier classification policy.
- NAFEMS LE1 benchmark.
- German Credit benchmark.

These depend on A-D and must not be used to claim that the protocol core is secure before those gates pass.

## Known design decisions still requiring freeze

1. Exact ASCII grammar and clause productions.
2. Unit registry and conversion semantics.
3. Evidence freshness and uncertainty model.
4. Formal monotonicity properties per field.
5. Tier scoring definitions and downgrade policy.
6. Grade derivation policy.
7. Run identity and replay context.
8. Revocation authority and trust distribution.
9. Maximum canonical AST and evidence sizes.
10. Proof artifact and reference-data manifest schema.
