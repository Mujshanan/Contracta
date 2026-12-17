# Contracta v2 Independent Verdict Recalculation v1

**Status:** Experimental candidate; not normative.

## Purpose
Independently recompute every logged runtime verdict from a signature-verified immutable v2 AST and source claims returned by the source-provenance verifier. Compare both verdict and deciding clause. A mismatch is a protocol rejection, not a new verdict.

## Supported semantics
- Evaluate ordinary rules in source-array order.
- A true comparison immediately returns that rule PASS or FAIL.
- A false comparison continues to the next rule.
- A missing value at the first rule that needs it immediately returns ABSTAIN attributed to that clause; later rules are not evaluated.
- The mandatory final default returns ABSTAIN.
- No aggregate severity, sorting, or post-hoc clause selection is permitted.

## Evidence preflight
- Each evidence_id identifies one declared AST evidence field.
- Contract digest, source ID, and unit must match.
- The current v1 nat/exact profile accepts canonical nonnegative integer strings with zero uncertainty.
- Values must lie within inclusive bounds.
- Measurement age uses verifier-supplied time and AST freshness_ms; future-dated claims reject.
- Duplicate claims and undeclared evidence fields reject.
- Missing claims produce ABSTAIN only when first-match evaluation reaches a rule requiring them.

## Log comparison
For each hash-chain-verified record, compare sequence index, contract digest, runtime verdict, and selected clause. A mismatch rejects with VERDICT_MISMATCH or EVAL_LOG_BINDING.

## Rejection categories
- EVAL_CONTRACT_TRUST
- EVAL_CONTRACT
- EVAL_EVIDENCE_BINDING
- EVAL_EVIDENCE_ENCODING
- EVAL_EVIDENCE_UNCERTAINTY
- EVAL_EVIDENCE_RANGE
- EVAL_EVIDENCE_FRESHNESS
- EVAL_LOG_BINDING
- VERDICT_MISMATCH

## Limitations
The contract must come from verify_signed_contract and source claims from verify_execution_provenance_with_sources. The evaluator semantic version is now a required recalculation input and must be externally pinned; every record must match it. Every record must also agree on the run evidence digest and source-attestation digest set. The secure recalculation API accepts a verifier-issued `VerifiedEvidenceBundle`, not producer-authored mappings. Rust keeps its capability fields private. Python's type guard prevents accidental API misuse but is not a security boundary against arbitrary code executing inside the same interpreter; deployments with hostile in-process code must isolate verification or use the Rust core. Recalculation checks the bundle's run ID, contract digest, evidence digest, and exact source-attestation digest list against the log. This milestone does not yet integrate artifact-closure and mandatory-guarantee checks into the recalculation call. Recalculation establishes agreement with the AST semantics for supplied authenticated evidence; it does not prove physical truth, source independence, or engineering assumptions.
