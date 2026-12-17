# Contracta Error-Handling Contract

**Status:** Normative design note for Contracta Core v1.  
**Principle:** Errors never silently become PASS. Invalid or unverified inputs cannot authorize certification.

## 1. Two distinct failure channels

Contracta MUST distinguish:

1. **Input errors**, returned before evaluation as typed errors. A malformed contract, evidence wire payload, cache record, or unsupported version is not an evaluation verdict.
2. **Evaluation outcomes**, returned as explicit verdict data after valid inputs enter the evaluator.

A parser or static validator MUST NOT convert an input error into `PASS`, `FAIL`, or an ordinary predicate result. Callers must receive a typed error with enough path/context to locate the defect.

Suggested Rust surface:

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractaError {
    Parse { path: String, detail: String },
    Schema { path: String, detail: String },
    InvalidVersion { expected: u64, found: u64 },
    EmptyIdentifier { field: String },
    InvalidEnvelopeBounds { rule: String },
    ZeroContractionDenominator { rule: String },
    InvalidContractionRatio { rule: String },
    DepthLimitExceeded { max_depth: usize, found: usize },
    NodeLimitExceeded { max_nodes: usize, found: usize },
    DocumentTooLarge { max_bytes: usize, found_bytes: usize },
    InvalidInteger { path: String, detail: String },
    InvalidDigest { path: String },
    Serialization { detail: String },
}
```

The exact enum may evolve, but errors MUST remain typed and path-aware. Avoid narrowing mathematical natural numbers to `u128` in the v1 wire contract: v1 uses arbitrary-precision nonnegative integers. A bounded implementation may reject values it cannot represent, but MUST report an input/implementation error rather than wrap or truncate.

## 2. Parse and static validation

Before evaluation, reject:
- invalid JSON, duplicate object keys, missing required fields, wrong types, unknown fields, unknown variants, and unsupported versions;
- empty contract/rule identifiers and duplicate rule names;
- negative, fractional, exponent-form, or otherwise invalid values in natural-number fields;
- invalid digest syntax;
- zero contraction denominators, ratios not satisfying `0 <= ratio_num < ratio_den`, and reversed envelope bounds;
- rule, AST depth, node-count, and document-size limit violations.

A supplied `on_fail: PASS` is a static error. An omitted `on_fail` means `FAIL`. Unknown fields MUST NOT be ignored and MUST NOT acquire permissive defaults.

## 3. Trusted evidence preflight

Evidence booleans such as `well_formed` and `in_envelope` are producer assertions, not authority. The verifier MUST independently establish evidence well-formedness and envelope membership from trusted inputs before using them.

After this independent check:
1. invalid or incomplete evidence short-circuits to `INVALID_EVIDENCE`;
2. otherwise, evidence outside the admissibility envelope short-circuits to `OUT_OF_ENVELOPE`;
3. only then may predicates execute.

No rule evaluation occurs after either short circuit. Audit output records the short-circuit reason.

## 4. Runtime predicate errors and verdict lattice

Predicate evaluation returns `TRUE`, `FALSE`, `UNKNOWN`, or `ERROR`.

- `TRUE` maps to rule `PASS`.
- `FALSE` maps to the rule's non-PASS `on_fail`, defaulting to `FAIL`.
- `UNKNOWN` maps to `ABSTAIN`.
- `ERROR` maps to `INVALID_EVIDENCE`.

The strict severity order is:

`INVALID_EVIDENCE > OUT_OF_ENVELOPE > ABSTAIN > FAIL > PASS`.

Aggregation is the maximum under this order.

**Arithmetic policy:** a mathematically valid comparison that evaluates to false is `FALSE). A zero denominator, malformed operand, or arithmetic operation that cannot be evaluated safely is an invalid evaluation state (`ERROR`), never a false comparison manufactured to hide the fault. In Core v1, arbitrary-precision natural-number semantics avoid multiplication overflow. A bounded backend MUST use checked/overflow-safe arithmetic; if it cannot decide safely, it MUST return `ERROR` (hence `INVALID_EVIDENCE`) or a separately specified `UNKNOWN` only when the uncertainty is genuinely epistemic. It MUST NOT wrap, saturate, panic, or pass.

A failed predicate can never map to PASS, even if an untrusted caller attempts to supply such an action. The parser rejects that contract; the evaluator should also defensively enforce the floor.

## 5. Reuse and cache invalidation

A cache hit is not evidence. `INHERITED` is permitted only after independently validating current evidence and confirming equality of the contract evaluation digest, payload digest, complete ordered upstream dependency closure, verifier semantics/version, and evaluation-relevant configuration, together with a prior PASS.

On mismatch, missing/corrupt entry, failed validation, or hashing/serialization failure:
- do not return `INHERITED`;
- return `WITHDRAWN` until a fresh evaluation is complete;
- return `RECERTIFIED` only after a complete fresh evaluation establishes PASS under the current contract and verifier.

Canonicalization or hashing failure is an error, not an unhashed certification path.

## 6. Rust, Lean, and Python boundaries

- Rust parsing/validation APIs return `Result<T, ContractaError>`; evaluation APIs return an explicit verdict/result structure.
- Python bindings map Rust input errors to a documented custom `ContractaError` (or a suitable `ValueError` subclass). They MUST NOT swallow exceptions or coerce errors into verdicts.
- Lean models the same distinction between well-formed inputs and evaluation outcomes. Theorems about verdict aggregation apply only after the input validity assumptions are established.
- All language implementations consume the same fixtures and agree on input rejection, predicate outcomes, verdicts, and reuse dispositions.

## 7. Audit records

Each evaluation audit record SHOULD include:
- contract/evidence digests and verifier version;
- `verdict`;
- `short_circuited` and a stable short-circuit/error code when applicable;
- `triggered_rules` and per-rule predicate outcome;
- structured error code and safe diagnostic message;
- reuse disposition and the identity checks that caused recertification/withdrawal.

Audit JSONL MUST be deterministic under the published canonical profile where deterministic fields are concerned. Diagnostics MUST NOT contain secrets or unbounded raw payloads.

## 8. Required conformance cases

Fixtures/tests MUST cover malformed JSON, unknown fields, duplicate keys, wrong version, empty/duplicate identifiers, negative/fractional/oversized integers, zero denominator, invalid ratio, reversed bounds, depth/node/document caps, invalid evidence preflight, out-of-envelope preflight, arithmetic error, false predicate, UNKNOWN, attempted PASS failure action, digest/closure mismatch, serialization failure, and Python boundary exception mapping.
