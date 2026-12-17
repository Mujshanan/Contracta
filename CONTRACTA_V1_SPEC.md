# Contracta Core Wire Specification v1

**Status:** Draft for implementation agreement  
**Normative terms:** MUST, MUST NOT, SHOULD, and MAY are used as requirements keywords.

## 1. Scope and layering

Contracta has two layers:

1. The higher-level ML contraction DSL describes spaces, domains, operators, contraction claims, invariants, and iterations.
2. Contracta Core v1 is a restricted, deterministic gate/evidence IR shared by Lean 4, Rust (`contracta-core`), and Python (`contracta`).

This document specifies layer 2. It is not the complete syntax of the higher-level DSL.

## 2. Wire format

- Encoding: UTF-8 JSON.
- Schema version: integer `1`.
- Unknown fields and unknown tagged-union variants MUST be rejected.
- Duplicate JSON object keys MUST be rejected by parsers before schema validation.
- JSON numbers used by core predicates MUST be integers, never floating point.
- Identifiers and strings MUST be valid Unicode; canonical hashing normalizes strings to NFC.
- Contract rule order is preserved in the wire representation. Verdict aggregation is nevertheless order-independent.
- Rule names MUST be non-empty and unique within a contract.
- Resource limits are part of the implementation profile: maximum 256 rules, maximum predicate depth 32, maximum 4096 predicate nodes, and maximum 1 MiB canonical contract/evidence document. Implementations MAY impose stricter limits but MUST publish them and MUST NOT silently truncate.

## 3. Contract

A Contract has:
- `id`: non-empty string;
- `version`: exactly integer 1;
- `rules`: ordered array of GateRule;
- optional `metadata`: descriptive data only.

Metadata MUST NOT affect evaluation, reuse, or verdicts. It MAY be included in the contract digest only if the canonical profile explicitly includes it. For v1, metadata is excluded from the evaluation digest; tags are likewise non-semantic.

A GateRule has:
- `name`: non-empty unique identifier;
- `pred`: one Pred expression;
- optional `on_fail`: a non-PASS verdict action.

If `on_fail` is omitted, it defaults to FAIL. If a producer supplies PASS as `on_fail`, the contract is statically invalid. A false predicate MUST never produce PASS.

## 4. Evidence

Evidence contains:
- `well_formed`: producer assertion, not trusted until recomputed by the verifier;
- `in_envelope`: producer assertion, not trusted until recomputed by the verifier;
- `upstream_hashes`: ordered list of canonical SHA-256 digests;
- `payload_digest`: canonical SHA-256 digest.

The verifier MUST independently validate structure, recompute payload identity where the payload is available, and recompute envelope membership from trusted policy/input data. Producer-supplied Boolean flags are hints only and MUST NOT independently authorize PASS.

Digest syntax is `sha256:` followed by exactly 64 lowercase hexadecimal characters. Upstream hash arrays are ordered unless a higher-level schema explicitly declares a set and defines canonical sorting.

## 5. Predicate AST

The only v1 predicate variants are:

- `true_pred`
- `within_envelope { actual, low, high }`
- `contraction_bound { prev_norm, curr_norm, ratio_num, ratio_den }`
- `hash_match { expected, actual }`
- `and { left, right }`
- `or { left, right }`
- `not { inner }`

No general recursion, unbounded loops, arbitrary expressions, function calls, external I/O, or runtime callbacks are permitted inside the AST.

### 5.1 Integer semantics

All numeric fields are nonnegative mathematical integers. `within_envelope` is true exactly when `low <= actual <= high`; `low > high` is a static contract error.

For a strict contraction, `contraction_bound` is true exactly when:
`curr_norm * ratio_den <= prev_norm * ratio_num`.

The static checker MUST require `ratio_den > 0` and `0 <= ratio_num < ratio_den`. The latter enforces a strict contraction factor. Products are evaluated using mathematical unbounded-integer semantics. Implementations with bounded machine integers MUST use checked multiplication or an equivalent overflow-safe comparison. Overflow MUST NOT wrap, saturate silently, or yield PASS. If an implementation cannot decide safely, it returns an evaluation ERROR (INVALID_EVIDENCE); it MUST NOT manufacture FALSE merely to hide an arithmetic fault.

The v1 reference numeric domain is arbitrary-precision nonnegative integers. Rust may use checked `u128` as an optimization only when it can prove the operation is safe; otherwise it must use a big-integer implementation or abstain. Lean uses `Nat`. Python uses `int`.

### 5.2 Predicate evaluation

Predicate evaluation produces one of:
- TRUE: predicate established;
- FALSE: predicate refuted;
- UNKNOWN: insufficient or inconclusive evidence;
- ERROR: malformed input or invalid evaluation state.

Boolean combinators use strong Kleene three-valued logic for TRUE/FALSE/UNKNOWN. ERROR is propagated and mapped to INVALID_EVIDENCE at the evaluation boundary. No UNKNOWN or ERROR may be treated as TRUE.

For AND: FALSE dominates; TRUE AND TRUE is TRUE; otherwise UNKNOWN.  
For OR: TRUE dominates; FALSE OR FALSE is FALSE; otherwise UNKNOWN.  
For NOT: TRUE maps to FALSE; FALSE maps to TRUE; UNKNOWN remains UNKNOWN.

## 6. Verdicts and aggregation

Verdict values:
- PASS
- FAIL
- ABSTAIN
- OUT_OF_ENVELOPE
- INVALID_EVIDENCE

The v1 deterministic severity order is:

`INVALID_EVIDENCE > OUT_OF_ENVELOPE > ABSTAIN > FAIL > PASS`.

Aggregation is the maximum under this order. This join is associative, commutative, and idempotent. Therefore rule ordering cannot improve the aggregate verdict.

Pre-flight evaluation:
1. Parse and statically validate the contract and evidence.
2. Recompute evidence well-formedness and envelope membership.
3. If evidence is invalid, return INVALID_EVIDENCE without evaluating rules.
4. Else if evidence is outside the trusted envelope, return OUT_OF_ENVELOPE without evaluating rules.
5. Otherwise evaluate rules and aggregate their mapped verdicts.

Rule mapping:
- TRUE -> PASS for that rule.
- FALSE -> the rule's `on_fail`, default FAIL.
- UNKNOWN -> ABSTAIN.
- ERROR -> INVALID_EVIDENCE.

A contract with zero rules is invalid in v1; this avoids vacuous PASS. The evaluator MUST defensively ensure that no failed predicate can map to PASS, even though the parser rejects PASS as an `on_fail` action.

`triggered_rules` is diagnostic output. It MUST be sorted lexicographically by rule name in canonical output, independent of source order. The original rule array remains ordered in the Contract.

## 7. Reuse and invalidation

ReuseDisposition values:
- INHERITED
- RECERTIFIED
- WITHDRAWN

INHERITED is permitted only when all conditions hold:
1. Current evidence is independently well-formed and in-envelope.
2. Prior verdict is PASS.
3. Contract evaluation digest matches.
4. Payload digest matches.
5. The complete ordered upstream-hash closure matches.
6. Verifier semantics/version and relevant execution configuration match.
7. No required check has been added, removed, weakened, or left unverified.

If any identity-bearing input changes, the prior result MUST NOT be inherited. The system chooses:
- RECERTIFIED when the current evidence has been fully re-evaluated and passes under the current contract and verifier;
- WITHDRAWN when prior certification is invalidated and no replacement certification has been completed or the new evaluation fails/abstains.

A cache hit alone is never evidence of validity.

## 8. Canonical serialization and hashes

The canonical profile is a deterministic JSON encoding with:
- UTF-8 output;
- NFC-normalized strings;
- lexicographically sorted object keys by Unicode code point;
- no insignificant whitespace;
- JSON booleans/null in lowercase;
- integers in base-10 with no leading zeros (except zero itself), no plus sign, and no negative zero;
- no floating-point values;
- arrays retaining order;
- duplicate object keys rejected.

The canonicalizer MUST apply schema-defined semantic exclusions before serialization. For the Contract evaluation digest, exclude descriptive metadata/tags. For Evidence digest, include all evidence fields. Hash bytes are:

- `SHA256(UTF8("contracta.v1.contract:") || canonical_contract_bytes)`
- `SHA256(UTF8("contracta.v1.evidence:") || canonical_evidence_bytes)`
- `SHA256(UTF8("contracta.v1.closure:") || canonical_closure_bytes)`

The digest string is `sha256:` plus lowercase hexadecimal output. The closure object includes contract digest, evidence digest, payload digest, ordered upstream hashes, verifier semantic version, and all evaluation-relevant configuration digests.

Implementations MUST publish golden byte strings and digest values. JSON serialization libraries MUST NOT be assumed canonical by default.

## 9. Cross-language conformance

Lean 4, Rust, and Python implementations MUST consume the same golden fixtures and produce identical:
- static validity outcomes;
- predicate outcomes;
- verdicts;
- reuse dispositions;
- canonical byte sequences;
- SHA-256 digest strings.

Fixtures MUST cover PASS, FAIL, ABSTAIN, OUT_OF_ENVELOPE, INVALID_EVIDENCE, invalid zero denominator, invalid ratio, reversed envelope bounds, large-integer multiplication, predicate-depth/resource limits, and cache invalidation.

## 10. Required Lean properties

The Lean development SHOULD prove:
1. Verdict join associativity, commutativity, and idempotence.
2. PASS is the bottom element of the severity order.
3. A FALSE predicate cannot map to PASS.
4. UNKNOWN cannot map to PASS.
5. Invalid evidence pre-flight prevents rule evaluation.
6. Evaluation is deterministic for a fixed valid input.
7. Rule permutation does not change aggregate verdict.
8. Reuse inheritance implies equality of all required identity digests and prior PASS.
9. Changed dependency closure prevents INHERITED.

## 11. Error handling\n\nInput parsing and static validation failures are typed errors, not verdicts. They MUST be returned before evaluation with field/rule path context; they MUST NOT be converted to PASS or another evaluation verdict. Evaluation outcomes remain explicit verdict data. The normative cross-language requirements are in [docs/error-handling.md](docs/error-handling.md).\n\n## 12. Version policy

This document defines Contracta Core Wire v1. Changes that alter accepted wire shapes, predicate meaning, verdict ordering, canonicalization, or reuse semantics require a new major wire version. Clarifications that do not change behavior may be added as errata.
