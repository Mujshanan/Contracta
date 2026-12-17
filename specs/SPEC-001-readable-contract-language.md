# SPEC-001 — Readable Contract Language

**Status:** Normative Draft (experimental; isolated from Contracta 1.10/Core v1/SC-01)  
**Version:** 0.1.0-draft

## 1. Scope and authority
SPEC-001 defines a readable display format whose parsed canonical AST, not presentation text, is authoritative for identity. Invalid display documents MUST fail closed. This draft does not alter existing normative profiles.

## 2. Character repertoire
Permitted: printable ASCII U+0020–U+007E, TAB, CR, LF, and exactly ¶ ├ └ │ ─ ✓ ✗ ◐. Any other code point produces BAD_GLYPH with one-based line/column and zero-based UTF-8 byte offset.

Delimiters are ASCII lines CONTRACT <identifier> and END CONTRACT. The earlier § delimiters are intentionally replaced rather than adding a new Unicode control glyph. The ± marker is forbidden.

## 3. Numbered nodes and hierarchy
A node begins with ¶ and a path of at least two non-negative decimal integers separated by dots, followed by optional whitespace and text. Example: ¶3.1.2 verdict := PASS.

The final path component is the sibling ordinal. Siblings share the exact preceding path prefix, MUST be unique, and MUST be dense. For each sibling group, the first ordinal MUST be 0 or 1; all following ordinals are consecutive. A parent need not be materialized. Thus ¶1.0 and ¶1.1 are siblings; ¶1.0 and ¶2.0 are not. A one-component path is malformed.

Connector lines use zero or more four-column guide indentation units followed by ├── or └── and a numbered node. Connector depth MUST equal the number of path components minus one. The most recent node at the preceding connector depth MUST have a path prefix matching the numbered node's parent path; a section root ¶N.0 supplies the parent prefix for its first-level children. A mismatch in depth or parent identity produces TREE_MISMATCH. Connectors are presentation metadata.

## 4. Presentation and continuations
Blank lines and guide-only lines containing spaces/TAB and │ or ─ are ignored. Spacing around the first := outside quoted strings is presentation-only. A non-node line may continue the preceding node only when more deeply indented and the preceding text is lexically open (quoted string, open delimiter, or dangling continuation operator). Otherwise it is UNNUMBERED_CLAUSE; open syntax at EOF is CONTINUATION_ERROR.

Continuation text is preserved with one LF between physical lines and MUST be more deeply indented than its parent line. A new numbered node or END CONTRACT while the previous node remains lexically open produces CONTINUATION_ERROR. Lexical delimiter tracking ignores parentheses and brackets inside quoted strings. Whitespace inside quoted strings is not collapsed. Full expression grammar is deferred.

## 5. Trailer
The trailer is optional. If any trailer path is present, ¶0.0 and all four fields ¶0.1–¶0.4 are required. Hash and signature values are omitted from canonical identity to avoid self-reference; public key and key fingerprint remain bound.

- SHA-256 digest: sha256: plus exactly 64 hex digits.
- Ed25519 signature: ed25519: plus exactly 128 hex digits (64 bytes).
- Ed25519 public key: ed25519: plus exactly 64 hex digits (32 bytes).
- key: SHA-256 fingerprint of decoded public-key bytes, formatted sha256: plus 64 hex digits.
- The supplied hash MUST equal SHA-256 of the canonical bytes defined in Section 6. A mismatch produces TRAILER_HASH_MISMATCH and the document is rejected.
- The signature MUST be an Ed25519 signature over those same canonical bytes. The separate reference verifier MUST reject an invalid signature. It MUST recompute canonical bytes and their digest from the parsed nodes, and independently check the public-key fingerprint before signature verification; it MUST NOT treat a caller-constructed ParseResult as an unforgeable parser capability. Signature verification is not performed by the parser.

Encoding shape is not cryptographic verification. Zero-filled signature fixtures test shape only and MUST NOT be described as verified. A valid signature establishes only that the corresponding private key signed the canonical bytes; it does not establish that the key is trusted or authorized.

### 5.1 Signer trust policy (experimental reference layer)

The reference authorization layer accepts a versioned `SPEC-001-TRUST/1` policy containing unique key fingerprints, corresponding Ed25519 public keys, explicit authorization scopes, and a revocation flag. A signer is TRUSTED only when the document parses, its signature verifies, its embedded key and fingerprint match exactly one policy entry, that entry is not revoked, and the requested scope is explicitly listed.

Unknown keys, malformed policies, malformed requested scopes, and invalid parse results produce ABSTAIN. A validly identified but revoked key, an unauthorized scope, or an invalid signature produces REJECTED. This authorization decision is separate from parser acceptance and cryptographic signature verification.

The in-memory policy object API remains an unauthenticated test/reference interface and MUST NOT be used as a trust boundary. The authenticated envelope layer uses a strict JSON envelope containing exactly a policy object and a detached Ed25519 signature. The signed canonical policy object binds the policy version, identifier, positive integer sequence, and sorted key entries; each key entry binds its public key, SHA-256 fingerprint, lexicographically sorted scope list, and revocation flag. Duplicate JSON object keys, extra/missing fields, floats, non-finite constants, wrong types, malformed keys, duplicate fingerprints, duplicate scopes, and invalid policy schemas MUST fail closed.

The envelope signature is verified against a root public key pinned out-of-band. The expected policy ID is also pinned by the host and MUST exactly match the signed policy ID; a different or missing expected ID produces ABSTAIN. This prevents an otherwise valid old policy under a different identifier from silently creating a fresh sequence namespace. The envelope cannot nominate or replace its own root. Missing or malformed pinned root material produces ABSTAIN; an invalid root signature produces REJECTED. A successfully authenticated policy whose sequence is less than or equal to the caller-supplied high-water mark produces REJECTED. The high-water mark MUST be stored durably outside this module and updated atomically before the policy is used. The authenticated signer-authorization helper accepts the original envelope bytes, not a caller-constructed verification result. It requires a persistence callback that atomically compares the supplied prior sequence and durably advances the high-water mark; a missing callback, false result, or exception produces ABSTAIN and no signer authorization. The reference repository includes a SQLite adapter that uses WAL mode, synchronous=FULL, and BEGIN IMMEDIATE transactions for atomic compare-and-set. It binds each policy ID to one pinned-root fingerprint, accepted sequence, and policy digest; a root change for an existing policy ID fails closed. Its test suite covers reopen/restart persistence, stale writes, concurrent writers, root changes, malformed state, and invalid input. This adapter is a local durable-state implementation, not a complete rollback-resistant trust anchor: an attacker able to replace/restore the database file, its directory, or backups can roll state back. Production deployments MUST protect the database and backups with OS permissions and operational controls, and MUST use hardware-backed or externally anchored monotonic state if rollback by a privileged attacker is in scope. A missing high-water mark is permitted only during controlled first installation. Root rotation/recovery, trusted time, and externally anchored rollback protection remain outside this adapter.

## 6. Canonical representation
Canonical UTF-8 JSON has lexicographically serialized object keys, no insignificant whitespace, direct UTF-8 characters, RFC 8259 string escaping, and nodes sorted by integer path tuple. The canonical object binds the delimiter contract identifier and each node's path (integer array) and text. Connector glyphs, blank lines, guide lines, and spacing around the first := outside quoted strings are excluded. Trailer hash and sig nodes are omitted; pub and key remain. SHA-256 is computed over canonical bytes. This draft defines a single root digest, not a Merkle tree.

## 7. Verdict boundary
Parser diagnostics precede semantic evaluation. Missing, non-finite, or out-of-bounds evidence is intended to yield ABSTAIN at a separate preflight/evaluation layer. Valid admitted evidence uses first-match rule order; ordinary rule failure yields FAIL. Parser itself never emits PASS/FAIL/ABSTAIN. Division MUST be guarded or lazy; derived expressions MUST NOT be eagerly evaluated before preconditions.

## 8. Error catalogue
BAD_GLYPH, GAP, TREE_MISMATCH, CONTINUATION_ERROR, UNNUMBERED_CLAUSE, DUPLICATE_PATH, MALFORMED_PATH, TRAILER_FORMAT, TRAILER_KEY_FINGERPRINT, TRAILER_HASH_MISMATCH, DELIMITER_ERROR.

## 9. Conformance and maturity
See SPEC-001-conformance-catalogue.md. A fixed OpenSSL-generated Ed25519 vector is checked by the Python reference verifier to provide cross-implementation evidence for the signed canonical payload. The Python parser and separate Ed25519 verifier are reference implementations, not a security boundary. The verifier repeats canonical identity and fingerprint checks as defense in depth because Python ParseResult objects are caller-constructible. Expression parsing, semantic type checking, key authorization/provisioning/revocation, trusted time, execution attestation, Merkle proofs, and Lean proofs are not implemented by this draft.
