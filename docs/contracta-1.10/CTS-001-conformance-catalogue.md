# CTS-001 — Contracta 1.10 Conformance Catalogue

**Status:** Draft test standard  
**Profile:** Contracta Judgment Language 1.10  
**Purpose:** Shared Python, Rust, and Lean semantic test catalogue

## 1. Conformance model

Every vector has:
- unique identifier;
- profile/version;
- input fixture;
- expected stage;
- expected admission, verdict, cause, and status where applicable;
- expected canonical AST or digest where applicable;
- implementation notes.

Python and Rust MUST consume the same immutable fixtures. Lean MUST consume the same normalized semantic cases or generated AST fixtures. A test result is not conformant if implementations agree only after implementation-specific normalization.

A test marked BLOCKING MUST pass before the profile can be frozen.

## 2. Parser and grammar vectors

| ID | Case | Expected result | Priority |
|---|---|---|---|
| PAR-001 | Valid six-section contract | Parse | BLOCKING |
| PAR-002 | Missing definitions section | REJECT | BLOCKING |
| PAR-003 | Missing any other section | REJECT | BLOCKING |
| PAR-004 | Reordered sections | REJECT | BLOCKING |
| PAR-005 | Duplicate section | REJECT | BLOCKING |
| PAR-006 | Missing section seal | REJECT | BLOCKING |
| PAR-007 | Clause after seal | REJECT | BLOCKING |
| PAR-008 | Duplicate clause number | REJECT | BLOCKING |
| PAR-009 | Non-sequential clause number | REJECT | BLOCKING |
| PAR-010 | Unknown glyph | REJECT | BLOCKING |
| PAR-011 | Inline comment | REJECT | BLOCKING |
| PAR-012 | Tab in signed source | REJECT | BLOCKING |
| PAR-013 | CRLF, BOM, or forbidden control | REJECT | BLOCKING |
| PAR-014 | Trailing content after END CONTRACT | REJECT | BLOCKING |
| PAR-015 | Misaligned but otherwise valid columns | Same AST | BLOCKING |

## 3. Version vectors

| ID | Input | Expected result |
|---|---|---|
| VER-001 | 1.10 | [1,10] |
| VER-002 | 1.09 | [1,9] |
| VER-003 | 1.1 | REJECT |
| VER-004 | 01.10 | REJECT |
| VER-005 | 1.100 | REJECT |
| VER-006 | Compare 1.10 and 1.09 | 1.10 is newer |
| VER-007 | Unsupported language version | REJECT |
| VER-008 | Formatter-only version change | Same AST digest if AST unchanged; different source digest |

All version tests are BLOCKING.

## 4. AST and typing vectors

| ID | Case | Expected result |
|---|---|---|
| AST-001 | All six AST sections present | ACCEPT |
| AST-002 | Missing AST section | REJECT |
| AST-003 | Unknown AST field | REJECT |
| AST-004 | Unknown node tag | REJECT |
| AST-005 | Duplicate identifier | REJECT |
| AST-006 | Unresolved identifier | REJECT |
| AST-007 | Cyclic dependency | REJECT |
| AST-008 | Bool supplied where Int required | ABSTAIN / BAD_TYPE |
| AST-009 | Float or non-finite numeric input | ABSTAIN / BAD_TYPE |
| AST-010 | Rational denominator zero | REJECT if static literal; otherwise ABSTAIN at runtime |
| AST-011 | Non-reduced rational AST node | Normalize before AST construction or REJECT at canonical AST boundary |
| AST-012 | Derived value supplied by caller | ABSTAIN / EXTRA |
| AST-013 | Dead rule or unused derived declaration | REJECT |
| AST-014 | Nested array | REJECT |

## 5. Surface normalization vectors

| ID | Surface A | Surface B | Expected |
|---|---|---|---|
| NRM-001 | `@payments → sum` | `sum(@payments)` | Same AST and H_ast |
| NRM-002 | `x → percent income` | `percent(x,income)` | Same AST and H_ast |
| NRM-003 | `base ± a ± b` | `base + a + b` | Same AST and H_ast |
| NRM-004 | Different alignment spaces | Same tokens | Same AST and H_ast |
| NRM-005 | Different clause order | Same declarations reordered | Different AST when order is semantic |
| NRM-006 | Different rule order | Same rules reordered | Different AST and H_ast |
| NRM-007 | Threshold 36 changed to 35 | — | Different H_ast |
| NRM-008 | Same AST, different surface layout | — | Same H_ast, different H_source |

All normalization vectors are BLOCKING.

## 6. Evidence vectors

| ID | Input | Expected result |
|---|---|---|
| EVD-001 | All primitive keys valid | Evidence admitted |
| EVD-002 | Missing required key | ABSTAIN / MISSING |
| EVD-003 | Extra key | ABSTAIN / EXTRA |
| EVD-004 | Missing and extra together | Missing cause selected first |
| EVD-005 | Boolean in Int scalar | ABSTAIN / BAD_TYPE |
| EVD-006 | Float, NaN, or infinity | ABSTAIN / BAD_TYPE |
| EVD-007 | Thirteen elements in max-12 array | ABSTAIN / BAD_COUNT |
| EVD-008 | Wrong array container | ABSTAIN / BAD_TYPE |
| EVD-009 | Boolean array element | ABSTAIN / BAD_ELEM_TYPE |
| EVD-010 | Out-of-range array element | ABSTAIN / OUT_OF_RANGE |
| EVD-011 | Caller sets docs_ok=1 without verifier proof | Reject/ABSTAIN per envelope admission; never accept as verified Gate |
| EVD-012 | Stale evidence | ABSTAIN / STALE_EVIDENCE |
| EVD-013 | Invalid provenance | ABSTAIN / INVALID_PROVENANCE |
| EVD-014 | Duplicate JSON object key | REJECT |

All evidence vectors are BLOCKING.

## 7. Arithmetic and boundary vectors

| ID | Case | Expected result |
|---|---|---|
| ARI-001 | Exact integer addition | Exact Int |
| ARI-002 | Exact rational ratio | Reduced Rational |
| ARI-003 | 1/3 + 1/6 | 1/2 |
| ARI-004 | percent(40,100) | 40 |
| ARI-005 | sum(empty) | 0 |
| ARI-006 | count(empty) | 0 |
| ARI-007 | max_of(empty), nonnegative array domain | 0 |
| ARI-008 | max_of(empty), negative-capable domain | REJECT |
| ARI-009 | Denominator precondition false | ABSTAIN at named precondition |
| ARI-010 | Division by zero despite admitted precondition | ABSTAIN / INTERNAL_ARITHMETIC_ERROR |
| ARI-011 | Exact equality at hard threshold 40 | Predicate >40 is false |
| ARI-012 | Value 41 against threshold 40 | Predicate >40 is true |
| ARI-013 | Rational equality at exact boundary | Exact comparison, no rounding |
| ARI-014 | Derived mathematical bound incomplete | REJECT contract |
| ARI-015 | Runtime derived value outside declared complete bound | ABSTAIN / DERIVED_OUT_OF_RANGE |

All arithmetic vectors are BLOCKING.

## 8. Rule and verdict vectors

| ID | Case | Expected result |
|---|---|---|
| RUL-001 | First rule matches ABSTAIN; later rule would FAIL | ABSTAIN |
| RUL-002 | First rule matches FAIL; later rule would ABSTAIN | FAIL |
| RUL-003 | No predicate matches; final else exists | Final else verdict |
| RUL-004 | Missing final else | REJECT |
| RUL-005 | Multiple else clauses | REJECT |
| RUL-006 | Rule order changed | Different AST and potentially different verdict |
| RUL-007 | Equality at hard threshold | Equality passes that strict hard-limit predicate |
| RUL-008 | Evidence gate fails while hard FAIL condition also holds | Evidence ABSTAIN takes precedence |
| RUL-009 | Earlier rule and later rule both true | First matching rule only |
| RUL-010 | Rule action inconsistent with glyph | REJECT |

All rule vectors are BLOCKING.

## 9. Debt reference vectors

For the reference debt contract, the corrected mathematical bounds are:
- payments_total: [0, 120000000];
- monthly_total: [0, 140000000];
- debt_total: [0, 1300000000];
- annual_income: [0, 120000000];
- burden_pct: [0, 14000000000], subject to income >= 1;
- leverage_pct: [0, 32500000000/3], subject to annual_income >= 1.

The primitive domains and preconditions MUST be fixed in the actual fixture before digest generation.

| ID | Input condition | Expected result |
|---|---|---|
| DEBT-001 | income 500000, existing payments [50000], new payment 80000, balance 2000000, rate 18, total debt evidence 3000000, arrears 0, valid verifier gates | PASS if all remaining rules are satisfied |
| DEBT-002 | income missing | ABSTAIN / MISSING:income |
| DEBT-003 | income = 0 | ABSTAIN at income-positive precondition |
| DEBT-004 | burden_pct = 40 | Hard limit passes; near-boundary rule may ABSTAIN |
| DEBT-005 | burden_pct = 41 | FAIL at burden hard-limit rule |
| DEBT-006 | arrears_months = 3 | FAIL at arrears rule |
| DEBT-007 | rate_pct = 37 | FAIL at rate rule |
| DEBT-008 | twelve payments each 10000000 | payments_total = 120000000 |
| DEBT-009 | maximum monthly components | monthly_total = 140000000 |
| DEBT-010 | valid primitive values exceed old burden/leverage policy-sized bounds | Contract with incomplete mathematical bounds is REJECT, not a runtime policy ABSTAIN |

## 10. Cryptographic vectors

| ID | Case | Expected result |
|---|---|---|
| CRY-001 | Valid source, AST, trusted fingerprint, signature | ACCEPT |
| CRY-002 | One-byte source mutation | REJECT |
| CRY-003 | AST threshold mutation | REJECT |
| CRY-004 | Signature mutation | REJECT |
| CRY-005 | Embedded public key and signature swapped consistently, external pin unchanged | REJECT |
| CRY-006 | Placeholder trailer | REJECT |
| CRY-007 | Uppercase or malformed hex | REJECT |
| CRY-008 | Wrong signature length | REJECT |
| CRY-009 | Wrong key length | REJECT |
| CRY-010 | Equivalent surface syntax with same AST but different source bytes | Same H_ast, different H_source, distinct source-bound signature |
| CRY-011 | Canonical JSON golden byte mismatch | Conformance failure |
| CRY-012 | Key revoked for new execution | REJECT for new execution under current trust policy |

Cryptographic vectors are BLOCKING. Exact deterministic test key, canonical bytes, digests, and signatures MUST be committed as fixtures before cryptographic conformance can be declared complete.

## 11. Resource and terminal vectors

| ID | Case | Expected result |
|---|---|---|
| RES-001 | Source exceeds 1 MiB | REJECT |
| RES-002 | More than 256 clauses | REJECT |
| RES-003 | More than 4096 AST nodes | REJECT |
| RES-004 | Expression depth >32 | REJECT |
| RES-005 | More than 10,000 runtime operations | ABSTAIN / RESOURCE_LIMIT |
| RES-006 | Runtime step limit exhausted | ABSTAIN, status STEP_LIMIT_EXHAUSTED |
| RES-007 | Completed judgment | status COMPLETED and exactly one verdict |
| RES-008 | Non-completed execution attempts PASS | Conformance failure |

## 12. Cross-language gate

The Python and Rust implementations MUST run all applicable vectors from the same fixture files. Lean MUST prove the generic semantic properties and check generated contract obligations without `sorry`.

A release candidate fails if:
- any mandatory vector disagrees;
- canonical bytes or digests differ;
- primary causes differ;
- one implementation accepts a contract another rejects;
- any invalid or inadmissible input produces PASS;
- a generated Lean proof contains `sorry`, `admit`, or an equivalent untrusted hole.

The test catalogue is not a substitute for implementation evidence. Passing a catalogue is necessary, not sufficient, for production assurance.
