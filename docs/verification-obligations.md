# Verification Obligations — v0.1

| ID | Obligation |
|---|---|
| C-001 | Every operator declares input and output spaces. |
| C-002 | Every metric is well-formed and compatible with its space. |
| C-003 | Every contraction factor satisfies 0 <= q < 1. |
| C-004 | Every contraction claim identifies its quantified domain. |
| C-005 | Fixed-point claims include completeness and non-emptiness preconditions as required. |
| C-006 | Invariant-domain preservation is checked independently. |
| C-007 | Empirical samples are never promoted to universal proof. |
| C-008 | Learned-operator evidence binds to the exact model and inference configuration. |
| C-009 | Non-finite values and invalid dimensions cannot support PASS. |
| C-010 | Unsupported constructs, incomplete checks, timeouts, and exceptions fail closed to ABSTAIN. |
| C-011 | Evidence identifies language, parser, checker, operator, and configuration versions/digests. |
| C-012 | Changes to identity-bearing inputs invalidate prior evidence. |
| C-013 | Identical canonical inputs and deterministic checker version produce identical verdicts. |
| C-014 | The checker reports proved, refuted, and unresolved obligations separately. |

## Assurance distinction

A numerical test can report that no counterexample was observed in tested points. It cannot discharge a universal contraction claim. Certified PASS requires a sound method appropriate to the claim and assumptions.

## Acceptance tests

1. A valid analytic contraction with all preconditions established can PASS.
2. A factor greater than or equal to one cannot PASS as a contraction.
3. A demonstrated pair violating the inequality causes FAIL.
4. Finite samples without a violation cannot certify a universal claim.
5. Missing invariant-domain proof prevents a Banach fixed-point conclusion.
6. Changed model digest invalidates prior learned-operator evidence.
7. NaN, infinity, dimension mismatch, missing artifacts, and unsupported methods cannot PASS.
8. An inconclusive interval or formal check yields ABSTAIN.
