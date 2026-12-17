# CLS-003 — Contracta 1.10 Evidence and Evaluation Semantics

**Status:** Draft normative specification  
**Profile:** Contracta Judgment Language 1.10

## 1. Outcome classes

Contracta distinguishes contract admission from judgment.

Admission:
- ACCEPT: contract is structurally valid, trusted, and authorized for evaluation.
- REJECT: contract cannot be admitted. No judgment verdict is produced.

Judgment:
- PASS
- FAIL
- ABSTAIN

Execution status is a separate field:
- COMPLETED
- STEP_LIMIT_EXHAUSTED
- RESOURCE_LIMIT_EXCEEDED
- INTERNAL_ERROR

A completed execution has exactly one judgment verdict. A non-completed execution MUST NOT report PASS or FAIL; it reports ABSTAIN with a stable cause and its execution status.

## 2. Normative execution phases

A conforming evaluator MUST execute these phases in order:

1. Input decoding and size checks.
2. Surface parsing and complete-document validation.
3. AST static validation and type checking.
4. Canonical AST construction and digest verification.
5. Signature verification and external signer authorization.
6. Primitive evidence-envelope validation.
7. Precondition evaluation.
8. Derived evidence evaluation in deterministic dependency order.
9. Derived mathematical range checks in declaration order.
10. First-match judgment-rule evaluation.
11. Execution-record construction and sealing.

A failure in phases 1–5 is REJECT. A failure in phases 6–9 is ABSTAIN. Phases 10–11 occur only after successful evidence admission and derived evaluation.

## 3. Primitive evidence envelope

The evidence envelope MUST contain exactly the primitive keys declared by the contract and the required envelope metadata. Caller-supplied derived fields are extra keys and are rejected as evidence.

Missing keys and extra keys produce ABSTAIN with deterministic causes. Cause precedence:
1. Missing keys, sorted by canonical identifier order.
2. Extra keys, sorted by canonical identifier order.
3. Scalar type errors, sorted by identifier.
4. Array container/count errors, sorted by identifier.
5. Array element type/range errors, sorted by identifier then index.
6. Primitive range errors, sorted by identifier.

JSON duplicate keys are an input-encoding/structure error and cause REJECT before evidence evaluation. They are not treated as an ordinary extra-key condition.

Boolean values MUST NOT be accepted as Int or Gate. Floats, NaN, infinities, decimal objects, strings, null, dictionaries, tuples, and unsupported runtime types are invalid numeric evidence and cause ABSTAIN with stable typed causes.

Arrays MUST be ordered lists of Int values. Count is checked before element validation. Each element is checked in ascending index order.

## 4. Provenance and verifier-derived gates

A producer-supplied `docs_ok`, `fresh_ok`, `well_formed`, or `in_envelope` flag is not proof of the corresponding property.

Evidence provenance, freshness, document authenticity, and envelope membership MUST be recomputed by the configured verifier or a separately trusted policy service. The resulting Gate values are bound to the evidence envelope, verifier identity/version, and policy digest.

A Gate is not an ordinary caller-provided integer. A caller cannot set a verification gate to open merely by submitting 1.

A signature authenticates the contract and evidence attestation bytes; it does not establish that a physical measurement is truthful. Sensor, source, and measurement trust remain explicit assumptions.

## 5. Preconditions and division

Preconditions are declared in the definitions section and compiled into an ordered precondition list in the AST.

Preconditions MUST be evaluated after primitive evidence admission and before derived expressions. A false or unknown precondition returns ABSTAIN with the precondition's stable cause.

Every denominator used by ratio or percent MUST have a precondition proving it is strictly positive over the admitted execution. The evaluator MUST NOT rely on host-language exception behavior or lazy evaluation differences.

For the debt example, `income >= 1` is a precondition before evaluating burden_pct, and `annual_income >= 1` is a precondition before evaluating leverage_pct.

A denominator violation returns ABSTAIN at the named precondition, not a generic DIVISION_BY_ZERO and not a policy FAIL.

## 6. Derived evidence evaluation

Derived declarations are evaluated in canonical topological order. Independent nodes use lexical identifier order. Declared derived range checks are reported in original declaration order after the values have been computed.

All arithmetic is exact. Implementations MUST NOT use binary floating point or silently convert to approximate decimal arithmetic.

A derived value outside its declared complete mathematical bounds returns ABSTAIN with `DERIVED_OUT_OF_RANGE:<identifier>`. Because derived bounds are required to contain all valid mathematical results, this outcome indicates a contract/evaluator inconsistency or a violated precondition; it is not a policy threshold.

Division by zero is prevented by preconditions. If it nevertheless occurs due to an implementation defect or inconsistent AST, execution returns ABSTAIN with `INTERNAL_ARITHMETIC_ERROR`; it MUST NOT return PASS.

## 7. Judgment rules

Rules are evaluated in textual order after evidence admission.

Each rule has a Boolean predicate and one verdict action: PASS, FAIL, or ABSTAIN. The final rule MUST be exactly one unconditional else.

The evaluator MUST stop at the first matching rule. It MUST NOT reorder rules, evaluate later rules to override an earlier result, or aggregate results.

Strict comparisons preserve the declared equality convention. For example, `burden_pct > 40` is false at exactly 40. Equality passes that hard-limit predicate, although a later near-boundary rule may independently abstain.

The final else is reached only when all earlier predicates are false.

Evidence gates and preconditions are evaluated before hard FAIL rules. Therefore missing, stale, unsigned, or otherwise inadmissible evidence cannot be converted into FAIL or PASS by later rules.

## 8. Cause model

Every ABSTAIN MUST have exactly one primary cause and MAY have an ordered list of secondary diagnostics.

Primary causes use stable machine-readable identifiers. Examples:
- `MISSING:<field>`
- `EXTRA:<field>`
- `BAD_TYPE:<field>`
- `BAD_COUNT:<field>`
- `BAD_ELEM_TYPE:<field>[<index>]`
- `OUT_OF_RANGE:<field>`
- `STALE_EVIDENCE:<field>`
- `INVALID_PROVENANCE:<field>`
- `PRECONDITION_FALSE:<name>`
- `DERIVED_OUT_OF_RANGE:<name>`
- `RESOURCE_LIMIT:<limit>`
- `INTERNAL_ARITHMETIC_ERROR`

For a given contract, envelope, trust policy, and evaluator profile, primary-cause selection MUST be deterministic.

## 9. Loop and terminal state

V1.10 permits only:
- max_steps = 1;
- continue_on = NONE;
- one judgment evaluation.

The terminal execution status is COMPLETED for a normal verdict. If the operation or resource budget is exhausted, status is STEP_LIMIT_EXHAUSTED or RESOURCE_LIMIT_EXCEEDED and verdict is ABSTAIN.

Execution status and judgment verdict MUST NOT be collapsed into a single enum. A sealed record contains both.

## 10. Determinism

For identical canonical AST, primitive evidence, verifier-derived gates, trust policy, evaluator profile, and resource profile, conforming implementations MUST produce identical:
- admission result;
- source and semantic digests;
- evidence closure digest;
- derived values;
- verdict;
- primary cause;
- matched rule;
- execution status;
- execution-record digest.

Any disagreement is a conformance failure. Implementations MUST NOT use locale, platform float behavior, map iteration order, wall-clock time, or nondeterministic scheduling to influence judgment.

## 11. Resource limits

The initial interoperable profile sets:
- maximum source document: 1 MiB;
- maximum clauses: 256;
- maximum AST nodes: 4,096;
- maximum expression depth: 32;
- maximum array cardinality: 12;
- maximum rational numerator or denominator: 4,096 bits;
- maximum integer magnitude in a runtime value: 4,096 bits;
- maximum evaluation operations: 10,000;
- maximum steps: 1.

A contract exceeding a static structural limit is REJECT. Runtime exhaustion after admission is ABSTAIN with a resource cause. Implementations MAY impose stricter documented local limits, but MUST NOT claim full profile conformance if they do.

## 12. Execution record

The record MUST bind:
- profile and language version;
- contract revision;
- source digest;
- semantic AST digest;
- signer and trusted key fingerprint;
- evidence payload digest;
- evidence closure digest;
- verifier and evaluator profile digests;
- verdict;
- primary cause;
- matched rule, if any;
- execution status;
- derived-value digest;
- record digest.

The record schema and hash-chain protocol require the separate CTIS execution-record standard. This document defines required semantic fields, not the final wire encoding.
