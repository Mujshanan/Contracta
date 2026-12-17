# CLS-002 — Contracta 1.10 Canonical AST and Type System

**Status:** Draft normative specification  
**Profile:** Contracta Judgment Language 1.10

## 1. Scope

CLS-002 defines the canonical typed AST produced by CLS-001. All evaluators and proof generators MUST consume this AST or its canonical serialized form. Python, Rust, and Lean MUST NOT independently reinterpret the rich surface.

The AST is the semantic boundary of Contracta 1.10.

## 2. Top-level AST

The top-level AST MUST contain all six sections, including empty-but-present section objects where permitted by the grammar:

```json
{
  "profile": "contracta.judgment",
  "language_version": [1, 10],
  "formatter_version": [1, 10],
  "contract_revision": "1",
  "definitions": {},
  "identity": {},
  "evidence": [],
  "rules": [],
  "loop": {},
  "guarantees": []
}
```

This is a structural illustration, not a complete instance. Unknown top-level fields are rejected in v1.10. Section loss is a conformance failure.

The exact field schema, required fields, and node tags MUST be versioned. Field presence MUST NOT be inferred from a default unless the schema explicitly defines that default.

## 3. Canonical value representation

The AST permits only schema-defined objects, arrays, strings, booleans, and integer-pair version arrays. JSON null and floating-point numbers are forbidden.

Arbitrary-precision Int values MUST be encoded as canonical decimal strings inside typed AST nodes. Rational values MUST be represented as reduced numerator/denominator decimal strings with positive denominator.

Examples:

```json
{"node":"Int","value":"1300000000"}
{"node":"Rational","numerator":"7","denominator":"3"}
{"node":"Bool","value":true}
```

Canonical integer strings:
- use base 10;
- contain no leading plus;
- contain no leading zeros except the value zero;
- use `0`, never `-0`;
- are bounded by the published AST integer-bit resource limit.

A rational has denominator greater than zero and coprime numerator and denominator. Zero is represented as 0/1.

## 4. Types

V1.10 defines:

- `Int`: arbitrary-precision signed integer, subject to resource limits.
- `Rational`: exact normalized rational.
- `Bool`: true or false.
- `Gate`: a verifier-produced closed/open value, represented semantically as 0 or 1.
- `Array<Int, min_count, max_count>`: ordered flat array of bounded integers.
- `Verdict`, `Text`, `Digest`, and `Time`: non-calculation types.

There is no implicit conversion from Bool to Int or Gate. Python booleans MUST NOT be accepted as integers. Gate values cannot be supplied as ordinary untrusted numeric evidence; they are produced by the designated verifier or trusted policy evaluator.

Verdict, Text, Digest, and Time cannot participate in arithmetic or comparisons in v1.10.

## 5. Evidence declarations

Primitive scalar declaration nodes contain:
- identifier;
- primitive type;
- inclusive lower and upper bounds;
- provenance requirement;
- source/evidence role.

Array declarations additionally contain:
- element type;
- element lower and upper bounds;
- minimum cardinality;
- maximum cardinality.

V1.10 arrays are flat and contain only Int values. Maximum cardinality is 12 in the initial profile. An array declaration with minimum cardinality greater than maximum cardinality is statically invalid.

Derived declarations contain:
- identifier;
- inferred result type;
- typed expression AST;
- inclusive mathematical result bounds;
- ordered dependency identifiers.

Caller-supplied values for derived declarations MUST be rejected as extra evidence. Derived values are recomputed by the evaluator.

## 6. Expression grammar and typing

Permitted binary operators:
- addition `+`;
- subtraction `-`;
- multiplication `*`.

Permitted functions:
- `min(a,b)`;
- `max(a,b)`;
- `abs(a)`;
- `clamp(x,l,u)`;
- `ratio(a,b)`;
- `percent(a,b)`;
- `sum(array)`;
- `count(array)`;
- `max_of(array)`.

`sqrt` is excluded from v1.10. It requires a later language version because exact square-root semantics and result typing need a separate standard.

Typing:
- Int + Int, Int - Int, and Int * Int produce Int.
- Any permitted mixed Int/Rational arithmetic produces Rational.
- ratio and percent produce Rational.
- sum(Array<Int>) produces Int.
- count(Array<Int>) produces Int.
- max_of(Array<Int>) produces Int, with the specified empty-array convention.
- min/max require compatible numeric types.
- clamp requires compatible numeric types and statically valid lower/upper ordering.

Division by zero is not a valid numeric result. A denominator precondition MUST be declared and evaluated before an expression that uses it.

## 7. Array function semantics

For ordered array A:
- sum(A) is the exact sum of all elements; sum(empty)=0.
- count(A) is the cardinality; count(empty)=0.
- max_of(A) is the largest element; max_of(empty)=0.

The empty-array maximum convention is valid only for arrays whose element lower bound is nonnegative. For arrays permitting negative values, max_of(empty) is a static contract error.

Array order is retained in the evidence digest even though sum and max_of are permutation-invariant. This preserves source evidence identity.

## 8. Pipe and accumulation normalization

The parser MUST lower pipe forms into the same function-call AST nodes:
- `x → sum` becomes `sum(x)`;
- `x → count` becomes `count(x)`;
- `x → max_of` becomes `max_of(x)`;
- `x → percent y` becomes `percent(x,y)`;
- `x → ratio y` becomes `ratio(x,y)`.

Accumulation lines fold left-to-right:
`base ± a ± b` becomes `add(add(base,a),b)`.

Equivalent surface forms MUST have identical semantic ASTs and semantic digests.

## 9. Dependency graph

Every derived declaration MUST have a statically resolvable dependency graph.

- Unknown identifiers cause REJECT.
- Cycles cause REJECT.
- Forward references MAY be accepted only if the complete graph is acyclic and evaluation order is deterministic.
- The canonical topological order is determined by dependency edges with lexical identifier order as the tie-breaker.
- The AST MUST preserve source declaration order separately for deterministic range-check and diagnostic ordering.
- Unused derived declarations and dead rules are rejected unless explicitly marked as permitted metadata by a future profile.

## 10. Derived mathematical bounds

Primitive bounds define the admissible input domain.

Derived bounds are mathematical domain bounds, not policy thresholds. For every derived expression, the contract author MUST declare bounds that contain every possible result over the full declared primitive input domain and all declared preconditions.

A static range analysis MUST establish that the declared derived interval is conservative and complete. If it cannot establish this, the contract is REJECTED or must narrow its primitive domain / add a precondition. A runtime derived value outside its declared interval produces ABSTAIN with a named internal-consistency cause; it MUST NOT be converted into a policy FAIL.

Policy thresholds belong in rules, not in derived mathematical bounds.

For the debt example with 12 payments each at most 10,000,000, new payment at most 10,000,000, monthly interest at most 10,000,000, income at least 1 when division is enabled, and new balance at most 100,000,000:
- payments_total maximum = 120,000,000;
- monthly_total maximum = 140,000,000;
- debt_total maximum = 1,300,000,000;
- annual_income maximum = 120,000,000;
- burden_pct maximum = 14,000,000,000;
- leverage_pct maximum = 32,500,000,000/3.

The original monthly_total bound of 130,000,000 and burden/leverage bounds of 300/1000 are not complete mathematical bounds for those primitive domains. They MUST be corrected or the primitive domains narrowed.

## 11. Definitions and reserved names

Definitions may declare permitted types, transformations, constants, and preconditions. They MUST NOT redefine built-in operators, built-in functions, verdict meanings, cryptographic algorithms, canonicalization, or evaluation precedence.

Built-in names are reserved. Duplicate identifiers, suffix/type conflicts, and collisions between definitions and uses are rejected.

Naming suffixes such as `_pct`, `_months`, `_ok`, `_total`, and `_count` are lint rules unless a specific profile elevates them to static requirements. A suffix MUST NOT override the declared AST type.

## 12. Conformance

A conforming AST implementation MUST:
1. preserve all six sections;
2. reject unknown fields and node tags;
3. preserve rule and array order;
4. normalize equivalent pipe/function and accumulation forms;
5. reject invalid typing and cycles;
6. enforce exact rational normalization;
7. prove or validate completeness of derived mathematical bounds;
8. produce identical canonical ASTs across implementations.
