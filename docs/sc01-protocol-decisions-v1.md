# SC-01 Protocol Decision Record

**Status:** Design decisions for the first end-to-end implementation slice  
**Authority:** Proposal; subordinate to `CONTRACTA_V1_SPEC.md` and `docs/trust-model-and-sc01-protocol-v1.md`  
**Purpose:** Resolve implementation choices without silently changing existing experimental SC-01 fixtures.

## 1. Decision summary

| ID | Decision | Rationale |
|---|---|---|
| ADR-SC01-01 | Keep SC-01 text contracts and Core v1 JSON contracts as distinct profiles. | They have different schemas and semantics; apparent similarity must not imply wire compatibility. |
| ADR-SC01-02 | A verified contract is created only by the verification factory and owns immutable canonical bytes. | A frozen dataclass containing mutable dictionaries is not an authorization boundary. |
| ADR-SC01-03 | The public signing API parses and validates the complete body before signing. | No normal API may sign arbitrary caller-created ASTs. |
| ADR-SC01-04 | Verification always requires an externally provisioned fingerprint. | The embedded public key is not a trust anchor. |
| ADR-SC01-05 | Contract authorization and execution attestation are separate roles and keys. | The contract signer approves rules; the execution attestor signs a particular run. |
| ADR-SC01-06 | The first profile is single-contract, single-run and context-neutral. | Project/tenant/environment binding requires explicit signed fields and a new profile revision. |
| ADR-SC01-07 | The independent verifier recomputes verdicts and chain links; it does not trust producer-supplied verdict fields. | Integrity of a record is not proof that its contents are semantically correct. |
| ADR-SC01-08 | Existing experimental vectors remain immutable. Any digest/message change requires a new named profile and vectors. | Prevents silent protocol drift. |

## 2. Profile separation and canonical identity

SC-01 text contracts and Contracta Core Wire v1 are separate input profiles.

- SC-01 parses the five-section text grammar and produces its own validated semantic AST.
- Core v1 parses the JSON wire schema and produces the Core v1 AST.
- Neither parser may accept the other's representation by heuristic conversion.
- A conversion, if later required, must be an explicit compiler with conformance tests proving preservation of rule order, numeric meaning, failure behavior and identity-bearing fields.

The current experimental SC-01 fixture uses the digest domain `contracta.v1.contract:`. Core v1 also specifies a contract digest domain with that spelling. This shared prefix MUST NOT be interpreted as evidence that the two canonical ASTs are interchangeable.

**Before either profile is declared stable**, the project must resolve this domain-prefix collision. The recommended stable-profile change is a profile-specific domain, for example:

```text
contracta.sc01.text.v1.contract:
```

That change alters digest values and therefore MUST be introduced as a new explicitly named SC-01 profile revision with new golden vectors. Do not rewrite existing experimental fixtures or claim they use the new domain.

Canonicalization is an algorithm, not a call to a language's default JSON serializer. The profile specification must fix:
- accepted value types;
- UTF-8 and Unicode normalization behavior;
- object-key ordering;
- duplicate-key and normalized-key-collision rejection;
- integer representation;
- array ordering;
- semantic-field inclusion/exclusion;
- exact domain prefix.

The canonical byte sequence, not a pretty-printed document, is the identity-bearing artifact.

## 3. Signing and verification API

### 3.1 Supported signing API

The supported API is conceptually:

```python
sign_contract_body(body: str, private_key: Ed25519PrivateKey) -> SignedText
```

It MUST:
1. enforce byte and character limits;
2. parse the complete closed grammar;
3. apply all static and cross-field validation;
4. construct the semantic AST internally;
5. canonicalize that AST;
6. compute the profile-specific digest;
7. construct the exact versioned signature message;
8. sign that message;
9. serialize the signed envelope.

A public `sign_ast` function is not part of the supported API. If a low-level primitive is needed for tests or internal use, it must be clearly marked unsafe/internal and must not be used by normal application code.

### 3.2 Verification API

The supported verification API is conceptually:

```python
verify_signed_contract(
    signed_text: str,
    expected_fingerprint: TrustedFingerprint,
) -> VerifiedContract
```

It MUST recompute every identity field from the parsed body. It MUST compare the recomputed fingerprint with the independently supplied trust pin before returning a verified value.

The result owns:
- exact canonical bytes;
- canonical digest;
- signer identifier;
- public-key fingerprint;
- format, formatter and semantic-profile versions.

The result exposes no mutable AST. If structured access is needed, it returns immutable typed values or defensive copies whose digest is checked before use. Python object privacy is not a security sandbox; code in the same process remains trusted.

## 4. Key roles and lifecycle

### 4.1 Contract authorization key

The contract authorization key signs the rules and their declared semantics. Its trust pin is provisioned out of band.

### 4.2 Execution-attestation key

The execution-attestation key signs a terminal execution checkpoint. It SHOULD be distinct from the contract authorization key.

The checkpoint must bind at least:
- contract digest;
- evaluator semantic-version identifier;
- evidence/payload identity;
- final closure digest;
- final verdict and termination reason;
- number of executed steps;
- checkpoint protocol version.

A deployment may deliberately use the same physical key for both roles in a constrained experiment, but that is a documented trust-policy exception, not the default architecture.

### 4.3 Rotation and revocation

A fingerprint pin is sufficient for a reproducible local experiment, not a complete production key-management system. Production use requires a trusted key-status mechanism covering activation, expiry, revocation, compromise and historical verification. SC-01 v1 does not infer trusted signing time from an untrusted machine clock.

## 5. Replay and context binding

The first vertical slice is context-neutral: a valid signed contract can be reused wherever its fingerprint and profile are accepted.

A deployment that requires project, tenant, environment, solver, model or validity-window binding MUST put those values into explicit signed contract fields or a separately signed authorization envelope. Ambient process state MUST NOT silently affect the contract's meaning.

A future context-bound profile should define:
- canonical context schema;
- which fields are signed;
- who provisions expected context;
- whether the context is immutable or versioned;
- replay and supersession rules.

Until then, SC-01 makes no claim to prevent cross-project or cross-environment replay.

## 6. Evidence and verdict trust boundary

The signature authenticates the contract, not evidence.

For SC-02:
- producer-supplied `well_formed`, `in_envelope`, verdict, reason and rule-outcome fields are untrusted;
- the verifier validates evidence shape and bounds independently;
- payload digests are recomputed from the available canonical payload;
- every supported predicate is evaluated from verified inputs;
- UNKNOWN and unsupported evidence cannot produce PASS;
- parsing/static-validation errors remain protocol errors, not evaluation verdicts.

If the payload is unavailable, a digest can bind a claim about bytes but cannot establish the truth of those bytes or measurements.

## 7. Execution log and checkpoint boundary

For SC-03, each step record is bound to:
- protocol and evaluator semantic versions;
- contract digest;
- zero-based or one-based step index (one convention fixed by the profile);
- canonical evidence/payload digest;
- selected rule and computed verdict;
- previous closure digest;
- current closure digest.

The profile must choose one step-index convention and publish golden vectors. Step records are append-only within a run.

The verifier MUST recompute each step's verdict and closure from the contract and evidence. It MUST reject:
- gaps, duplicate indices, reordering or deletion;
- a step after a terminal PASS or FAIL;
- invalid continuation after ABSTAIN;
- a step count inconsistent with the termination reason;
- mismatched contract, evaluator or configuration identity;
- checkpoint claims inconsistent with the recomputed final closure.

A hash chain by itself does not prove completeness. Completeness is checked by reconciling the full supplied sequence with the authenticated terminal checkpoint and its claimed count/status. The checkpoint signature authenticates the attestor's statement; it does not prove that external sensors or solvers supplied truthful evidence.

## 8. Failure taxonomy

Keep three classes distinct:

1. **Protocol rejection:** malformed text, unsupported version, invalid signature, untrusted fingerprint, invalid canonical form. No evaluation verdict is produced.
2. **Evaluation verdict:** PASS, FAIL, ABSTAIN, OUT_OF_ENVELOPE or INVALID_EVIDENCE, as defined by the evaluator contract.
3. **Provenance rejection:** invalid chain, invalid checkpoint, missing/reordered steps, replay mismatch or inconsistent termination state.

A user interface may summarize all three as “not certified”, but machine-readable output must preserve the class and stable error code.

## 9. Threat-to-control matrix

| Threat | Required control | Acceptance test |
|---|---|---|
| Contract text modified | Recompute digest and verify signature | Mutate each identity-bearing clause; reject |
| Public key substituted | External fingerprint pin | Substitute key and self-consistent trailer; reject |
| Invalid or ambiguous syntax | Closed parser and strict decoding | Unknown, duplicate, reordered and malformed clauses; reject |
| Numeric boundary exploit | Bounded natural integers and exact arithmetic | Negative, over-limit, zero-denominator and ratio-boundary tests |
| Verified AST mutated | Immutable capability / owned canonical bytes | Attempt nested mutation; semantics remain unchanged or mutation is impossible |
| Caller bypasses parser | No public AST-signing or AST-evaluation authorization path | Caller-built AST cannot obtain a verified capability |
| Producer forges verdict | Independent evaluation | Flip verdict/rule/reason fields; verifier rejects |
| Evidence changed | Recompute payload digest | Change one payload value; reject |
| Log step removed or reordered | Recompute sequence and closure chain | Delete, duplicate and reorder steps; reject |
| Old run replayed | Bind run identity/context where required and verify checkpoint | Replay against a different contract/run context; reject when context is bound |
| Truncated log | Signed checkpoint count and final closure | Remove a step while retaining checkpoint; reject |
| False measurement | Independent measurement provenance, outside the hash protocol | Explicitly report as an assumption; do not claim cryptographic proof of truth |

## 10. C-01 acceptance gate

C-01 is complete only when all are true:

1. The profile grammar and numeric limits are frozen.
2. Canonicalization bytes and digest domain are unambiguous and versioned.
3. The signature message bytes are specified exactly.
4. Signing cannot bypass parsing and static validation through the supported API.
5. Verification requires an independently provisioned fingerprint.
6. A verified contract cannot be semantically mutated after verification.
7. Every negative test returns a protocol rejection, not a verdict.
8. Golden vectors cover canonical bytes, digest, signature message and fingerprint.
9. A second implementation can independently reproduce the canonical bytes and digest.
10. Documentation clearly states that authorization does not establish rule correctness or evidence truth.

## 11. Implementation order

1. Freeze a versioned profile and golden vectors before changing code.
2. Harden parser boundary handling and exact schema validation.
3. Replace mutable verified AST exposure with immutable semantic state.
4. Add signature substitution, mutation and bypass tests.
5. Add independent canonicalization conformance in Rust.
6. Only after C-01 passes, implement SC-02 evaluation over the verified semantic representation.
7. Implement SC-03 after SC-02 has a stable, independently recomputable verdict interface.

## 12. Non-goals

This record does not claim:
- that the current experimental Python implementation satisfies every control above;
- that SC-01 is production-ready;
- that Ed25519 proves the signer is a legitimate person;
- that a hash proves evidence is truthful;
- that Lean proves Python implementation correctness without a correspondence argument;
- that a signed checkpoint proves a physical computation was correct;
- that a single-key setup provides organizational governance or non-repudiation in every legal sense.
