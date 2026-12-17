# Contracta v2 Protocol Draft

**Status:** Design draft; not yet normative or implemented  
**Compatibility:** Contracta Core Wire v1 remains unchanged  
**Purpose:** Define a signed, deterministic, evidence-graded verdict protocol.

## 1. Security objective and non-objectives

Contracta v2 produces a verdict whose rule authorization, deterministic computation, evidence provenance, and assurance grade can be independently checked.

It does not prove that a contract is wise, that a model is well trained, that a measurement is physically true, or that a witness is honest. Each assurance claim MUST name its assumptions and evidence.

An LLM MAY propose a contract before authorization and explain a sealed result afterward. It MUST NOT participate in runtime rule evaluation, choose a verdict, alter evidence, or modify the sealed log.

## 2. Four runtime components

Every run has these components:

1. **Authorized contract:** a canonical contract signed before the run by a key whose fingerprint is provisioned independently.
2. **Bounded evidence:** typed measurements from declared sources, validated against signed bounds and source policies.
3. **Deterministic verdict:** first matching rule, producing exactly PASS, FAIL, or ABSTAIN.
4. **Sealed execution log:** append-only, hash-linked records and a signed terminal checkpoint.

Authorization failures, malformed contracts, invalid signatures, and invalid provenance are protocol rejections, not verdicts. Missing, stale, insufficient, or inconclusive but structurally valid evidence can produce ABSTAIN. A detected integrity violation is a protocol rejection and MUST NOT be converted into an ordinary ABSTAIN.

## 3. Verdict and assurance grade are separate

### 3.1 Verdict

The only v2 runtime verdicts are:

- PASS
- FAIL
- ABSTAIN

Rules are evaluated in source order. The first matching rule decides the verdict. A mandatory default rule decides when no earlier rule matches. There is no aggregation or severity lattice in this profile.

A PASS MUST identify its deciding clause and the exact evidence fields used. No PASS may arise from a missing value, unknown predicate, invalid unit, failed source verification, or unverified fallback.

### 3.2 Assurance grade

Every issued verdict carries exactly one grade:

- UNWITNESSED
- SOURCE_ATTESTED
- PARTIALLY_WITNESSED
- WITNESSED

The grade describes the achieved evidence/provenance controls, not the verdict's correctness or desirability. A FAIL can be WITNESSED; a PASS can be UNWITNESSED.

The grade is computed from recorded, verifiable guarantees. It MUST NOT be selected by a caller or model. Missing mandatory guarantees downgrade the grade to the highest grade whose complete requirements are met. Grade definitions are versioned policy, and each result records the policy digest and the satisfied/missing requirements.

A grade is not a scalar probability and MUST NOT be interpreted as one.

## 4. Canonical contract text profile

### 4.1 Encoding and rejection policy

The v2 text profile is ASCII-only, including structural markers. Unicode display glyphs MAY be used in documentation or a renderer but MUST NOT appear in signed source.

- Encoding: ASCII bytes.
- Line ending: LF only.
- Exactly one final LF.
- Maximum 384 bytes per line.
- Maximum total contract size: 65,536 bytes.
- Maximum 256 clauses total; maximum 64 clauses per section.
- No BOM, tabs, NUL, control bytes, DEL, non-ASCII bytes, bidi controls, zero-width characters, trailing spaces, or repeated spaces.
- No blank lines, comments, continuations, quoting escapes, or implicit defaults.
- Section order is fixed: identity, evidence, rules, loop, guarantees.
- Clause numbers are sequential within each section, starting at 1.
- Each section has exactly one closing seal, which is not a clause and is the final line of that section.
- Exactly one end marker follows the final section.
- The signed trailer has exactly four LF-terminated lines in this order: hash, sig, pub, key.
- Each trailer key appears exactly once. Unknown keys or extra bytes reject the whole file.
- Parsers MUST reject; they MUST NOT repair, normalize, trim, reorder, or infer.

### 4.2 Lexical conventions

Identifiers match `[a-z][a-z0-9_]{0,63}`. Section names and keywords are fixed lowercase ASCII tokens. Integers are canonical nonnegative decimal: `0` or a nonzero digit followed by digits; no plus sign, leading zero, decimal point, exponent, or separator. Units are identifiers from a versioned unit registry. Operators are selected from the grammar; arbitrary expressions are forbidden.

Free text is prohibited in signed grammar v1. Review annotations must be placed in a separately hashed artifact bound by the examination manifest. All fields affecting execution, tier, bounds, evidence source, exam size, or guarantees are typed and grammar-checked.

### 4.3 Five-section structure

The normative section names are:

1. identity
2. evidence
3. rules
4. loop
5. guarantees

Each section starts with its exact header and ends with its exact closing seal. The field-level productions are specified in the proposed [Text Grammar v1](contracta-v2-grammar-v1.md) and [Semantic AST v1](contracta-v2-ast-v1.md). These documents are candidate freezes pending review and executable conformance tests.

### 4.4 Trailer

The trailer syntax is:

```text
hash: sha256:<64 lowercase hex>
sig: ed25519:<128 lowercase hex>
pub: ed25519:<64 lowercase hex>
key: sha256:<64 lowercase hex>
```

The fingerprint is SHA-256 of the raw 32-byte Ed25519 public key. Verification MUST compare it to an independently provisioned trust pin. A self-supplied public key and matching self-supplied fingerprint do not establish trust.

## 5. Hash binding without circularity

The signed contract contains an examination-manifest digest. The manifest binds:

- the contract core digest;
- the proof artifact digest;
- the reference-data digest;
- the benchmark/exam specification digest;
- the mandatory-property profile digest;
- the exam-generation algorithm and version.

To avoid a circular hash dependency:

1. Compute `contract_core_digest` over the canonical semantic AST with only `examination_manifest_digest` and signature/trailer fields omitted.
2. Construct the canonical examination manifest containing that core digest and the external artifact digests.
3. Compute the manifest digest.
4. Insert the manifest digest into the contract AST.
5. Compute the final contract digest over the complete canonical AST, including the manifest digest.
6. Sign the specified domain-separated signature message containing the final contract digest and signer identity.

The exclusion list is fixed by schema and version; callers cannot request additional exclusions. The manifest does not control runtime rules. It lets reviewers verify external examination material without allowing that material to alter signed execution semantics.

## 6. Typed evidence and source declarations

Every evidence field declares:

- identifier;
- exact quantity type and unit;
- inclusive/exclusive lower and upper bounds;
- source class and source identity;
- freshness/validity policy;
- uncertainty representation where applicable;
- required attestation and challenge behavior for the declared tier.

Quantities MUST be dimensionally checked. Unit conversion MUST use a versioned deterministic registry and exact or explicitly bounded arithmetic. A bare number without its declared unit is invalid.

A source signature authenticates a source statement; it does not prove physical truth. Sensor claims SHOULD bind device/key identity, firmware identity where relevant, calibration record, timestamp, freshness, measurement method, uncertainty, and anti-replay data.

## 7. First-match semantics

Rules are ordered and each rule has a typed condition and one verdict. A mandatory final default rule is required. The first true condition wins. If a condition cannot be evaluated because evidence is missing or inconclusive under otherwise valid provenance, evaluation stops immediately and returns ABSTAIN attributed to that clause; later rules MUST NOT be evaluated. If all ordinary conditions are false, the mandatory default returns ABSTAIN. Invalid provenance is rejected before evaluation.

The evaluator is a total deterministic function over a validated contract and a validated evidence state. Runtime evaluation has no LLM calls, network calls, dynamic code, or external callbacks.

## 8. Proving before signing

A candidate contract MUST pass the pre-signing gate:

1. Human-decided examples with expected deciding clauses and verdicts.
2. Dry runs on identified historical data.
3. Boundary and adversarial tests.
4. Plain-language restatement reviewed against the executable contract.
5. Mandatory-property checks fixed before signing.
6. Lean 4 proofs for the declared formal obligations.
7. Independent review of units, source assumptions, bounds, and reference data.

Minimum formal obligations:

- evaluator totality and determinism;
- no PASS from missing, invalid, or out-of-envelope evidence;
- first-match determinism;
- mandatory default reachability and rule reachability analysis;
- every PASS has a named satisfied condition;
- monotonicity properties stated per quantity and direction;
- correspondence between the formal semantics and executable evaluator;
- agreement with human examples as finite conformance checks.

Human examples are tests, not general proofs. Lean proves only the stated properties. Correct units, suitable bounds, and wise rules remain human responsibilities.

## 9. Attention examination

The attention examination is an adoption-time contract-comprehension and adversarial examination. It is not a security boundary and does not prove that a model read every clause.

Cases are generated from a committed seed after the proposal is fixed. The seed derivation binds the contract digest and an owner-secret commitment. The exam specification fixes case generation, threshold-biased sampling, consistency traps, scoring, and the required response fields: verdict, deciding clause, and margin.

The reference answer is computed by an independent deterministic reference implementation. Another model MUST NOT act as the answer oracle.

Use commit-reveal so an independent reviewer can reproduce the challenge set after the exam. The secret is not a permanent obstacle to audit. The exam size formula and portfolio-value input are declared before the exam and recorded in the manifest.

Measure comprehension, adversarial detection, and integrity isolation separately. Passing the exam does not grant the model authority over runtime evaluation.

## 10. Assurance ladder and witness claims

The proposed tier ladder is L0 through L4. Each tier has a versioned set of mandatory guarantees. Tier inputs include decision value, irreversibility, and strategic-adversary exposure, each with fixed scoring definitions, evidence requirements, thresholds, and dispute handling.

A reviewer MUST be able to recompute the tier from declared inputs and the policy digest. Uncertain or disputed inputs MUST NOT silently select a lower tier.

A witness protocol records identity, independence checks, scope, sampling method, inspected artifacts, time, conflicts, compensation, and signed outcome. A single witness is not automatically sufficient: the protocol must define inspection coverage and re-inspection.

Deterrence calculations are declared assumptions, not proofs of honesty. Expected-utility analysis MUST distinguish enforceable financial penalties from reputational effects and model collusion/detection assumptions. The grade may state that declared deterrence conditions were met; it MUST NOT claim that lying was proven irrational in reality.

Proper-scoring-rule forecasts measure forecast calibration under the chosen scoring setup. They do not prove honesty in every inspection.

## 11. Revocation, suspension, and history

Historical verdict records and their originally issued grades are immutable. A later signed governance event may mark a contract, key, source, evaluator, or prior verdict as suspended, challenged, or invalidated for future reliance.

Key compromise, evaluator defects, or source compromise MUST support immediate suspension/revocation. A new contract version is required to change live semantics or tier requirements. The old record is retained and linked to the superseding event; it is not silently rewritten.

## 12. Sealed execution log

Each step binds:

- protocol and evaluator semantic versions;
- contract digest and run identifier;
- monotonically increasing step index;
- canonical evidence digest and source-attestation references;
- selected clause and verdict;
- assurance-grade evidence state;
- previous closure digest and current closure digest.

A terminal checkpoint, signed by an execution-attestation key distinct from the contract authorization key by default, binds the final closure, step count, termination reason, final verdict, grade, contract digest, evaluator identity, and run identity.

The verifier recomputes every verdict and closure. A hash chain alone does not prove completeness or truth. The checkpoint authenticates the attestor's statement and enables detection of truncation relative to the claimed count and closure.

## 13. Examination and runtime separation

Anything that changes the verdict is signed inside the contract: rules, thresholds, margins, bounds, units, evidence sources, uncertainty policy, tier, exam size, and executable guarantees.

Anything that evaluates contract quality is outside runtime judgment: benchmark data, cost matrices, proof artifacts, evaluation code, threshold-tuning procedures, and reviewer decisions.

The bridge is a signed digest reference through the examination manifest. External material can judge the contract but cannot alter its signed runtime semantics.

## 14. Benchmark profiles

### NAFEMS LE1 (proposed L0 profile)

The benchmark profile identifies the exact LE1 reference, stress quantity/location, units, element types, mesh sequence, solver settings, and reference-data digest. It evaluates reference error and mesh convergence separately. A medium-mesh result with acceptable pointwise error but insufficient convergence evidence MUST ABSTAIN under the declared profile.

Mesh hash and seed challenge bind the recorded mesh artifact; they do not alone prove that a solver executed it.

### German Credit (proposed L1/L2 profile)

The profile identifies the exact dataset release, preprocessing, split, random seeds, feature handling, and cost matrix. The commonly used Statlog release has 1,000 observations with 700 good and 300 bad cases and an asymmetric cost matrix. Dataset release and prevalence assumptions MUST be explicit; the South German corrected dataset is not interchangeable with Statlog.

Report total cost, PASS/FAIL coverage, ABSTAIN rate, false-PASS and false-FAIL counts, subgroup results, and margin/no-margin comparisons. The benchmark's class balance MUST NOT be treated as deployment prevalence without justification.

## 15. Conformance and release gates

A v2 release requires:

- frozen grammar and canonical bytes;
- permanent parser attack tests;
- exact signature and manifest golden vectors;
- Python/Rust acceptance and rejection parity;
- identical canonical AST bytes and digests;
- deterministic first-match verdict parity;
- typed-unit and boundary tests;
- independent recomputation of execution closures/checkpoints;
- Lean proof obligations plus executable correspondence evidence;
- explicit grade derivation tests;
- documented limits and non-claims.

Until these gates pass, the v2 profile remains experimental. Core v1 and SC-01 v1 remain separately versioned and are not silently reinterpreted as v2.
