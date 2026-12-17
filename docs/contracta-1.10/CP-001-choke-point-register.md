# CP-001 — Contracta 1.10 Choke-Point Register

**Status:** Active engineering register  
**Release rule:** Any open P0 choke point blocks a normative freeze and production claim.

## 1. P0 — Judgment and trust integrity

| ID | Choke point | Failure consequence | Required closure | Current state |
|---|---|---|---|---|
| CP-01 | Canonical AST schema | Parser differentials or ambiguous semantic identity | Publish exact machine-readable schema and canonical AST fixtures | SCHEMA DRAFT PUBLISHED; FIXTURES AND REVIEW OPEN |
| CP-02 | Source/AST identity and trailer boundary | Signature may bind different bytes than verifier expects | Freeze source-body boundary, source digest, AST digest, signature bytes | OPEN |
| CP-03 | Key authorization | Self-signed substituted key may be mistaken for trusted signer | External fingerprint/key policy and negative substitution vectors | SPECIFIED; TESTS OPEN |
| CP-04 | Evidence provenance | Caller can forge docs/freshness gates | Verifier-produced attestations bound to evidence and policy digest | SEPARATE SCHEMA DRAFT PUBLISHED; CRYPTOGRAPHIC BINDING AND TESTS OPEN |
| CP-05 | Preconditions and denominator safety | Division by zero or inconsistent guard order | Explicit precondition AST and shared evaluation order | SPECIFIED; PYTHON ORDERED EVALUATION TESTED (PRECONDITION ORDER); BROADER FIXTURES OPEN |
| CP-06 | Derived mathematical bounds | Valid evidence can abstain before a hard policy failure | Prove declared derived intervals contain all results over primitive domains | PYTHON RUNTIME RANGE CHECK TESTED; STATIC RANGE ANALYZER OPEN |
| CP-07 | Exact arithmetic | Python/Rust/Lean disagreement or overflow | Shared rational semantics and arithmetic vectors | PYTHON EXACT EXPRESSION EVALUATION TESTED; SEEDED ADVERSARIAL SWEEP ADDED; SHARED CROSS-LANGUAGE VECTORS OPEN |
| CP-08 | First-match semantics | Rule reordering changes verdict | Ordered rule AST and conflict vectors | PYTHON FIRST-MATCH EVALUATION TESTED; CONFLICT VECTORS OPEN |
| CP-09 | Resource limits | Denial of service or inconsistent termination | Enforce common static/runtime budgets | PYTHON STATIC EXPRESSION COST AND VALUE BIT CHECKS TESTED; RUNTIME METERING OPEN |
| CP-10 | Execution-record identity | Verdict detached from contract/evidence/evaluator | Final CTIS record and closure wire schema | OPEN; 1.10 EVIDENCE AST-DIGEST BINDING NOT YET ENFORCED |

## 2. P1 — Cross-language and formal assurance

| ID | Choke point | Required closure | Current state |
|---|---|---|---|
| CP-11 | Python/Rust parser agreement | Shared positive/negative surface fixtures | NOT STARTED for 1.10 |
| CP-12 | Canonical byte agreement | Golden canonical JSON bytes and digests in both implementations | PYTHON DRAFT ROUND-TRIP TESTED; CTIS GOLDEN VECTORS AND RUST AGREEMENT NOT STARTED |
| CP-13 | Lean semantics | Generic evaluator and first-match soundness theorems | NOT STARTED for 1.10 |
| CP-14 | Proof/code correspondence | Differential/property tests and explicit correspondence obligations | NOT STARTED |
| CP-15 | Key lifecycle | Activation, expiry, revocation and historical verification policy | DEFERRED |
| CP-16 | Compatibility with Core v1 and SC-01 | Explicit adapters or permanent profile separation | PROFILE SEPARATION SELECTED; ADAPTERS DEFERRED |

## 3. Specific semantic corrections

The debt example requires these corrections before it can become a signed golden contract:

1. `monthly_total` upper bound must be at least 140,000,000 for the stated primitive limits.
2. `burden_pct` upper bound must be 14,000,000,000 if income may be as low as 1.
3. `leverage_pct` upper bound must be 32,500,000,000/3 if annual income may be as low as 12.
4. `debt_count` should count `@balances`; alternatively rename it `payment_count` if it intentionally counts `@payments`.
5. `docs_ok` and `fresh_ok` MUST be verifier-produced Gate values, not caller-controlled integers.
6. `income >= 1` and `annual_income >= 1` must be preconditions before percentage expressions.
7. Evidence array keys and verifier attestations must have separate schemas so caller-supplied flags cannot satisfy trusted gates.

## 4. Freeze blockers

The following are mandatory before marking the 1.10 documents FROZEN:

- reviewed and frozen AST schema (draft schema now published);
- complete expression and declaration grammar;
- exact source-body/trailer boundary;
- deterministic canonical JSON byte fixture;
- deterministic Ed25519 golden vector;
- reviewed and frozen evidence-envelope and verifier-attestation schemas (draft schemas now published);
- executable Python parser/evaluator vectors;
- independent Rust agreement for all mandatory vectors;
- no unexplained mismatch in verdict, cause, digest, or status.

Lean proof development is a release-assurance milestone after the executable semantics stabilize; the specification must not claim Lean verification before those proofs and correspondence obligations exist.

## 5. Status discipline

A document draft is not a frozen standard. A test catalogue is not a passing test suite. A code path is not independently verified merely because it is deterministic in one implementation.

Every progress percentage MUST distinguish:
- specification drafting;
- normative freeze;
- Python implementation;
- Rust independent implementation;
- conformance testing;
- Lean formal assurance.

The overall project percentage MUST NOT average these phases in a way that hides a zero-progress critical phase.


## 6. Systems-evidence gates (CT-01 / CT-02)

| Gate | Required evidence | Current state |
|---|---|---|
| CT-01 | Independent Python/Lean 4 execution over byte-identical canonical AST and evidence; compare verdict, normalized cause, admission/bounds status and matched rule | PYTHON SEEDED ROBUSTNESS SUITE: 1,200 CASES; 50-TEST CI PASS; LEAN EXECUTABLE AND DIFFERENTIAL HARNESS NOT IMPLEMENTED; NOT RUN |
| CT-02 | Semantic mutation changes H_ast; old signature, verdict and proof-artifact identity are rejected against the new digest | PYTHON TESTS PASS FOR ED25519 SIGNATURE INVALIDATION + STALE VERDICT/PROOF-MANIFEST DIGEST REJECTION; THEOREM EXPORTER AND LEAN PROOF-ARTIFACT VERIFIER OPEN |

CT-01 zero-mismatch claims MUST exclude skipped, unexecuted, timed-out or malformed oracle cases. CT-02 proof invalidation means stale artifact rejection by identity binding; it MUST NOT assume every old Lean proof term becomes syntactically untypeable.
