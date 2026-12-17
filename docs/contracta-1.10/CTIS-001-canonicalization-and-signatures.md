# CTIS-001 — Contracta 1.10 Canonicalization and Signature Protocol

**Status:** Draft normative specification  
**Profile:** Contracta Judgment Language 1.10

## 1. Scope

CTIS-001 defines source identity, semantic AST identity, canonical serialization, signer authorization inputs, and signature verification for Contracta Judgment Language 1.10.

A signature authenticates authorization by a trusted key. It does not establish that the contract is wise, that evidence is truthful, or that an external computation is correct.

## 2. Two identities

Contracta maintains two distinct digests.

### 2.1 Source digest

The source digest identifies the exact UTF-8 signed surface bytes, including line endings and presentation whitespace after the strict source profile has accepted them:

`H_source = SHA256(UTF8("contracta.1.10.source\0") || source_bytes)`

A formatter-only change changes H_source.

### 2.2 Semantic AST digest

The semantic digest identifies the normalized canonical AST:

`H_ast = SHA256(UTF8("contracta.1.10.ast\0") || canonical_ast_bytes)`

Equivalent surface forms that compile to the same AST MUST have the same H_ast. Whitespace alignment and equivalent pipe/function notation do not change semantic identity.

A semantic change MUST change the AST and H_ast, except in the cryptographically negligible event of a hash collision.

## 3. Signature binding

The primary signature binds both exact source provenance and semantic identity. The signature message is the concatenation of:
- fixed domain separator `contracta.1.10.signature\0`;
- canonical signer identifier bytes;
- language version pair;
- formatter version pair;
- contract revision;
- H_source;
- H_ast.

Each variable-length field MUST use a fixed unambiguous length-prefix encoding. Integer pairs MUST use fixed-width unsigned big-endian 32-bit integers. Contract revision MUST use canonical unsigned big-endian 64-bit encoding. Digests are the raw 32-byte SHA-256 outputs, not their hexadecimal display strings.

This means semantically equivalent surface variants share H_ast but have different source-bound signatures. Deployments that want a semantic-only authorization profile require a separately versioned signature profile; they MUST NOT omit H_source ad hoc.

## 4. Canonical AST JSON profile

The canonical AST serializer MUST:
- emit UTF-8 without BOM;
- emit no insignificant whitespace;
- sort object keys lexicographically by Unicode code point;
- preserve array order;
- emit strings in NFC;
- reject invalid UTF-8 and normalization collisions;
- use JSON booleans in lowercase;
- prohibit JSON null;
- prohibit all floating-point numbers and exponent notation;
- represent arbitrary-precision numeric values using typed canonical decimal strings;
- reject duplicate object keys before materializing an object;
- reject unknown fields and node tags;
- escape quotation marks, reverse solidus, and control characters using one fixed minimal escaping rule;
- emit no trailing newline.

JSON integers are permitted only for schema-bounded structural fields such as the two small version components when the schema explicitly requires them. All calculation values use typed decimal-string nodes.

Generic JSON serialization libraries MUST NOT be assumed canonical by default.

## 5. Canonical decimal and rational encoding

Integer decimal strings use base 10, no leading plus, no leading zeros except `0`, and no negative zero.

Rational nodes contain numerator and denominator decimal strings. The denominator MUST be positive. Numerator and denominator MUST be coprime. Zero MUST be 0/1.

Equivalent fractions MUST normalize to the same rational AST node before canonical serialization.

## 6. Duplicate keys and Unicode

JSON duplicate keys MUST be detected by the parser before ordinary object construction. Duplicate keys are rejected.

All semantic strings MUST be valid Unicode and NFC-normalized. If two source keys normalize to the same canonical key, the document is rejected. Identifiers remain ASCII-only.

The signed surface profile separately rejects bidi controls, zero-width format characters, and other forbidden control/format code points.

## 7. Ed25519 signature and key fingerprint

The signature algorithm is Ed25519. The key fingerprint is:

`H_key = SHA256(raw_32_byte_public_key)`

Signature and public-key encodings use lowercase hexadecimal with exact lengths:
- public key: 32 bytes / 64 hex characters;
- signature: 64 bytes / 128 hex characters;
- fingerprint: 32 bytes / 64 hex characters.

The trailer contains exactly:
- `hash_source: sha256:<64 lowercase hex>`
- `hash_ast: sha256:<64 lowercase hex>`
- `sig: ed25519:<128 lowercase hex>`
- `pub: ed25519:<64 lowercase hex>`
- `key: sha256:<64 lowercase hex>`

Placeholder strings, malformed lengths, uppercase hex, duplicate fields, and extra trailer lines are rejected.

## 8. External authorization

The embedded public key and fingerprint are not trust anchors.

Verification MUST receive an expected fingerprint or trusted-key record from an out-of-band trust policy. It MUST:
1. parse and statically validate the complete source;
2. construct the canonical AST;
3. recompute H_source and H_ast;
4. require both trailer digests to match;
5. decode the key and signature;
6. recompute H_key;
7. require H_key and the embedded key fingerprint to match the independently supplied trusted fingerprint;
8. verify the Ed25519 signature over the exact CTIS-001 message;
9. check signer authorization, key status, profile scope, and any required revocation policy;
10. return an immutable verified-contract capability only if every check succeeds.

A valid signature under an untrusted key is REJECT.

## 9. Key lifecycle

CTIS-001 defines verification against a trusted key record; it does not itself provide a complete organizational key registry.

Production trust policy SHOULD define key activation, expiry, revocation, compromise handling, allowed signer identities, allowed language profiles, and historical verification rules. Static fingerprints alone do not prove trusted signing time.

A key revoked for new executions may remain usable for historical verification only under an explicit policy and trusted timestamp model.

## 10. Domain separation

Source digest, AST digest, key fingerprint, signature message, evidence digest, closure digest, and execution-record digest MUST use distinct versioned domain separators.

A digest computed for one purpose MUST NOT be accepted as another purpose.

## 11. Immutable verified capability

Successful verification returns a read-only value containing or owning:
- accepted source bytes or source digest;
- canonical AST bytes or immutable AST;
- source and AST digests;
- signer identifier;
- trusted key fingerprint;
- language and formatter versions;
- canonicalization and signature profile identifiers.

No public evaluation API may accept an arbitrary caller-constructed AST as an authorized contract. The verified capability MUST NOT expose mutable nested semantic state.

## 12. Required cryptographic vectors

The repository MUST publish deterministic golden vectors containing:
- exact source bytes;
- canonical AST JSON bytes;
- H_source;
- H_ast;
- exact signature message bytes;
- deterministic test public key;
- key fingerprint;
- signature;
- positive verification result;
- negative wrong-fingerprint and modified-source results.

Production signing keys MUST NOT be committed. Test keys MUST be clearly marked and generated from public deterministic test seeds.

## 13. Conformance

A conforming implementation MUST match every golden byte and digest exactly, reject malformed trailers and untrusted keys, and never return a verified capability after partial verification.
