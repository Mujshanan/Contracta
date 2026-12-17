# Contracta Trust Model and SC-01 Protocol v1

**Status:** Design proposal; not yet normative or implementation-complete  
**Applies to:** Contracta Core Wire v1 and the experimental Signed Contract profile (SC-01)  
**Purpose:** Define the trust boundaries, attacker model, authorization protocol, and acceptance conditions before expanding SC-01–SC-03.

## 1. Design objective

An independent verifier must be able to determine whether:
1. a contract is structurally valid under the declared profile;
2. the exact semantic contract was authorized by a trusted signing key;
3. the contract identity used by evaluation is the identity that was signed;
4. the verifier's trust assumptions and limitations are explicit.

SC-01 establishes authorization only. It does not establish that a contract is scientifically sound, that evidence is truthful, that an evaluator is correct, or that an execution log is complete. Those are separate SC-02 and SC-03 obligations.

## 2. System roles

- **Author:** writes the human-readable contract.
- **Signer:** controls an Ed25519 private key and authorizes a validated contract.
- **Producer:** supplies evidence and may execute the contract. It is untrusted by default.
- **Verifier:** independently parses, validates, canonicalizes, hashes, and verifies the signed contract using a trusted fingerprint obtained independently.
- **Trust administrator:** distributes trusted fingerprints and manages key status outside the contract document.

A deployment MAY combine roles, but the trust assumptions created by doing so MUST be documented. A verifier MUST NOT treat a public key embedded in the signed document as its own trust anchor.

## 3. Attacker model

### 3.1 In-scope attacker capabilities

Assume an attacker may:
- alter, truncate, reorder, duplicate, or replace contract text and trailer fields;
- supply malformed UTF-8, invalid Unicode, duplicate JSON keys, unknown fields, oversized inputs, or boundary numeric values;
- substitute an attacker-controlled public key and recompute an internally consistent signature;
- replay a previously valid signed contract in a different project, environment, or policy context;
- exploit parser differentials, canonicalization differences, integer overflow, mutable AST objects, or inconsistent version handling;
- invoke public APIs with caller-constructed objects rather than parser-produced objects;
- provide misleading metadata or producer-asserted evidence flags.

### 3.2 Out-of-scope assumptions for SC-01

SC-01 does not defend against:
- compromise or coercion of the trusted signer's private key;
- compromise of the trusted fingerprint distribution channel;
- a malicious or negligent signer approving a bad contract;
- denial of service beyond published resource caps and implementation hardening;
- false physical measurements or compromised sensors;
- a compromised verifier runtime or operating system;
- cryptographic breaks in SHA-256 or Ed25519.

These limitations MUST be visible in security documentation. A valid signature means “authorized by the holder of this trusted key,” not “correct,” “safe,” or “true.”

## 4. Trust invariants

The following are mandatory design invariants for an SC-01-conforming implementation:

**T1 — Closed input:** unsupported syntax, fields, clauses, encodings, or versions are rejected. No permissive recovery is allowed.

**T2 — Validate before signing:** the signing API accepts only a successfully parsed and semantically validated contract representation. A low-level raw-signing primitive, if exposed, MUST be clearly separated and MUST NOT be used by the normal API.

**T3 — One semantic identity:** the signed digest is computed from the validated semantic AST, not from presentation whitespace or an independently reconstructed interpretation.

**T4 — Trusted key pin:** verification requires an expected fingerprint supplied through a trust channel independent of the signed document. Embedded `pub` and `key` fields are untrusted claims until matched against that pin.

**T5 — Domain separation:** signature messages and content digests use distinct, versioned domain prefixes. A digest from one purpose MUST NOT be accepted as another purpose.

**T6 — Immutable verified value:** successful verification returns an immutable verified-contract value containing or owning the canonical bytes, digest, signer identity, public key, and profile/version. Evaluation MUST NOT accept a caller-created AST as proof of authorization.

**T7 — Revalidation at boundaries:** any API that accepts serialized or externally constructed values MUST validate them. Internal capability objects MUST not expose mutable semantic state.

**T8 — Deterministic failure:** malformed or unsupported input produces a typed rejection, never a PASS, implicit default, parser recovery, or partially verified object.

**T9 — Resource boundedness:** input byte length, clause count, nesting, token length, and numeric magnitude are bounded before expensive work. Limits are explicit and consistent across implementations.

**T10 — Version binding:** the contract format version, formatter/canonicalization profile, signature protocol version, and semantic profile are bound to the signed identity.

## 5. SC-01 processing protocol

### 5.1 Input and parsing

1. Accept a bounded byte sequence.
2. Decode strict UTF-8. Reject BOM, malformed sequences, forbidden control/format characters, and disallowed line endings according to the selected text profile.
3. Parse the complete document using the closed grammar.
4. Reject duplicate clauses, duplicate identifiers, missing mandatory clauses, unknown clauses, trailing content, and unsupported versions.
5. Apply semantic validation, including numeric-domain and cross-field constraints.
6. Produce a validated semantic AST.

No signature operation occurs before steps 1–6 succeed.

### 5.2 Canonicalization and identity

The canonicalizer MUST be a single specified algorithm shared by all conforming implementations. It MUST:
- apply schema-defined semantic exclusions;
- normalize strings to Unicode NFC;
- reject key collisions caused by normalization;
- sort object keys by Unicode code point;
- preserve array order;
- encode UTF-8 without a BOM;
- emit no insignificant whitespace;
- permit only integers, strings, booleans, null, arrays, and objects allowed by the schema;
- reject floating-point and non-finite values;
- reject duplicate object keys before materializing an object.

For the current SC-01 profile, the contract digest is:

```text
D_C = SHA256(
  UTF8("contracta.v1.contract:") || CanonicalJSON(validated_semantic_AST)
)
```

The exact canonical byte sequence is part of the protocol. Implementations MUST publish golden byte and digest vectors. A generic JSON serializer MUST NOT be assumed canonical merely because it sorts keys.

**Compatibility note:** Contracta Core v1 and SC-01 currently describe related canonicalization profiles. Before claiming cross-profile or cross-language conformance, the project MUST reconcile their precise treatment of metadata, Unicode, normalization collisions, and permitted value types. This document does not silently redefine the existing Core v1 wire specification.

### 5.3 Signature message

The current experimental SC-01 signature message is UTF-8 text:

```text
contracta.v1
<signer>
<contract-digest>
```

The signer identifier MUST satisfy the profile's restricted identifier grammar. The digest MUST be the canonical lowercase `sha256:` representation.

Ed25519 signs the exact message bytes. The signed trailer contains:
- `hash`: the computed contract digest;
- `sig`: Ed25519 signature bytes in lowercase hexadecimal;
- `pub`: raw Ed25519 public key bytes in lowercase hexadecimal;
- `key`: SHA-256 fingerprint of the raw public key.

The embedded key and fingerprint are integrity fields, not trust anchors.

### 5.4 Verification

Given signed text and an independently provisioned expected fingerprint:

1. Parse the complete document and trailer under the closed grammar.
2. Reconstruct and validate the semantic AST.
3. Recompute canonical bytes and contract digest.
4. Require the embedded digest to equal the recomputed digest.
5. Decode the public key and signature with exact lengths and encodings.
6. Recompute the public-key fingerprint.
7. Require both the embedded fingerprint and recomputed fingerprint to equal the independently supplied expected fingerprint.
8. Verify the Ed25519 signature over the exact versioned signature message.
9. Return a verified-contract capability only if every check succeeds.

Any failed step rejects the document. Verification MUST NOT return a partially trusted object.

### 5.5 Verified-contract capability

The verified value SHOULD expose read-only access to:
- canonical contract bytes;
- contract digest;
- signer identifier;
- public-key fingerprint;
- contract format version;
- canonicalization profile identifier;
- signature protocol version;
- semantic profile identifier.

It MUST NOT expose mutable dictionaries or lists that can change evaluation semantics after verification. In Python, a frozen dataclass alone is insufficient if it contains mutable nested objects. Prefer immutable typed structures or defensive copies plus digest revalidation at every trust boundary.

A capability object is an in-process API safety mechanism, not a cryptographic sandbox. Code executing in the same process may still be able to subvert the runtime.

## 6. Replay, context, and lifecycle

A valid signed contract can be replayed wherever its identity is accepted. SC-01 alone does not prevent this.

If deployment context matters, a future profile MUST bind explicit context fields into the signed semantic AST, such as:
- project or tenant identifier;
- intended environment or deployment;
- validity interval or policy epoch;
- contract sequence number or supersession identifier;
- permitted verifier/semantic profile.

Do not add ambient context implicitly. A verifier MUST know which context fields are signed and which are supplied externally.

Key rotation and revocation are not provided by a static fingerprint. Production deployments need a trusted key registry or signed key-status policy defining activation, expiry, revocation, compromise handling, and historical verification. A revoked key may remain valid for historical verification only under an explicit timestamp and policy model; SC-01 v1 does not infer trusted signing time.

## 7. Error model

SC-01 failures are protocol rejections, not evaluation verdicts. Implementations SHOULD expose stable error categories:
- `INPUT_ENCODING`
- `INPUT_LIMIT`
- `GRAMMAR`
- `UNSUPPORTED_VERSION`
- `STATIC_VALIDATION`
- `CANONICALIZATION`
- `DIGEST_MISMATCH`
- `KEY_ENCODING`
- `FINGERPRINT_MISMATCH`
- `SIGNATURE_INVALID`

Error messages MAY include safe field paths and diagnostic detail. They MUST NOT leak private key material or imply successful authorization after partial verification.

## 8. Required SC-01 conformance tests

A conforming implementation MUST test at least:

### Positive vectors
- exact signed sample verifies under the expected fingerprint;
- canonical bytes and digest match committed golden vectors;
- equivalent permitted formatting produces the same semantic digest, if the grammar permits such formatting;
- independent implementations agree on canonical bytes, digest, and signature message.

### Negative vectors
- one-byte contract mutation;
- threshold/rule mutation with stale signature;
- modified digest;
- modified signature;
- substituted public key and recomputed embedded fingerprint;
- wrong externally supplied fingerprint;
- malformed key/signature lengths and encodings;
- duplicate or reordered clauses;
- missing mandatory clause or seal;
- unknown clause and unsupported version;
- invalid UTF-8, BOM, forbidden controls, lone surrogate at API boundaries;
- Unicode normalization collision;
- negative or over-limit numeric values where prohibited;
- integer boundary and ratio boundary cases;
- oversized input and excessive clause counts;
- mutation of a verified object's nested state;
- caller-constructed AST passed to an authorization-required API.

Tests MUST assert rejection category where stable categories are specified. They MUST also assert that rejected inputs cannot produce a verified-contract capability.

## 9. Relationship to SC-02 and SC-03

SC-02 MUST consume the verified semantic contract identity and define evaluator correspondence between executable implementations and the formal model. The evaluator MUST NOT treat a signature as evidence that input measurements are true.

SC-03 MUST bind each execution record to the contract digest, evidence/payload digest, evaluator semantic version, and relevant configuration. A terminal checkpoint MUST be authenticated by a separately specified trust policy. Hash chaining alone does not establish completeness.

The independent verifier is the integration target: it re-parses and re-verifies the contract, independently recomputes supported verdict semantics, and validates the execution record and checkpoint.

## 10. Decisions intentionally deferred

The following are not silently decided here:
- whether Core v1 and SC-01 should share one canonicalization implementation or versioned profiles;
- whether execution checkpoints use the contract signer key or a distinct execution-attestation key;
- key registry, revocation, timestamping, and rotation protocol;
- contract context binding and supersession;
- exact binary envelope format for signed contracts;
- Lean theorem statements and the code-generation/correspondence strategy.

These decisions require separate proposals and conformance vectors before they become normative.

## 11. Acceptance criteria

SC-01 is ready to leave experimental status only when:
1. this trust model and protocol are reconciled with the Core v1 specification;
2. the canonicalization and signature byte protocols are frozen and versioned;
3. signing cannot bypass validation through the supported public API;
4. verification requires an external trusted fingerprint;
5. verified semantic state cannot be mutated after verification;
6. positive and adversarial golden vectors pass in Python and Rust;
7. cross-language canonical byte and digest agreement is demonstrated;
8. the implementation's documented claims match the tests and threat model.

Until then, SC-01 MUST be labeled experimental.
