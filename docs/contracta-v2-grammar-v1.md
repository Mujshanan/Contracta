# Contracta v2 Text Grammar v1 (proposed freeze)

**Status:** Foundational grammar candidate; not yet normative until reviewed and accepted.  
**Encoding profile:** ASCII, LF, one final LF.  
**Limits:** 65,536 total bytes; 384 bytes per line; 256 clauses total; 64 clauses per section.

This document freezes the first implementable surface. It deliberately supports a small typed language. Extensions require a new grammar version; parsers must not accept unknown productions.

## 1. Whole-file form

A file consists of exactly these lines/blocks in order:

```text
CONTRACTA 2
[identity]
1 id: <identifier>
2 version: 2
3 signer: <identifier>
4 tier: L0|L1|L2|L3|L4
5 manifest: sha256:<64-lowercase-hex>
-- end identity --
[evidence]
1 field: <identifier> type: nat unit: <identifier> lower: <uint> upper: <uint> source: <identifier> freshness_ms: <uint> uncertainty: exact
-- end evidence --
[rules]
1 clause: <identifier> verdict: PASS when: <identifier> <comparison> <uint>
2 clause: default verdict: ABSTAIN when: default
-- end rules --
[loop]
1 max_steps: <uint-positive>
-- end loop --
[guarantees]
1 requirement: <identifier> mandatory: true|false
2 note: <printable-ascii-text>
-- end guarantees --
END CONTRACTA 2
hash: sha256:<64-lowercase-hex>
sig: ed25519:<128-lowercase-hex>
pub: ed25519:<64-lowercase-hex>
key: sha256:<64-lowercase-hex>
```

The example is schematic: each section's clause count and fields are governed by the productions below. The trailer lines are always present in signed files. Exactly one LF follows the final trailer line.

The section seals and end marker are literal, case-sensitive lines. Section names occur exactly once and in the order shown. Clause numbering starts at 1 in each section and is contiguous. A clause number is followed by one ASCII space. Exactly one ASCII space separates tokens, except the free-text payload after `note: `, which is preserved byte-for-byte.

## 2. Lexical grammar

- `<identifier>`: `[a-z][a-z0-9_]{0,63}`.
- `<uint>`: `0` or `[1-9][0-9]*`; maximum value is 2^63-1.
- `<uint-positive>`: `[1-9][0-9]*`; maximum value is 2^63-1.
- `<digest>`: exactly 64 lowercase hexadecimal characters.
- `<signature>`: exactly 128 lowercase hexadecimal characters.
- `<public-key>`: exactly 64 lowercase hexadecimal characters.
- `<comparison>`: one of `<`, `<=`, `==`, `>=`, `>`.
- `<printable-ascii-text>`: 1–80 bytes from ASCII 0x20–0x7E; no leading/trailing space, no repeated adjacent spaces, and no structural line or control characters.

No quoting, escaping, comments, blank lines, tabs, Unicode, signed numbers, floats, exponent notation, or implicit coercions are defined. A lexical violation rejects the entire file.

## 3. Section productions

### 3.1 identity

Exactly five clauses, in this order:

1. `id`: contract identifier.
2. `version`: literal integer `2`.
3. `signer`: signer identity identifier; it is a claimed identity, not a trust anchor.
4. `tier`: one of L0–L4.
5. `manifest`: SHA-256 digest reference to the canonical examination manifest.

The independently provisioned trust pin is not read from this section.

### 3.2 evidence

One or more field declarations. Each declaration has exactly these fields and order:

`N field: ID type: nat unit: UNIT lower: UINT upper: UINT source: SOURCE freshness_ms: UINT uncertainty: exact`

- Field identifiers are unique within the contract.
- `lower <= upper`; the interval is closed.
- `nat` means a nonnegative integer measurement. No floating-point representation is admitted.
- `unit` is an opaque unit-registry identifier in grammar v1; registry membership and dimensional compatibility are static-validation obligations.
- `source` identifies a declared source class/identity token. The detailed source attestation is carried by evidence, not asserted by this line.
- `freshness_ms` is a maximum age. Zero means the source must provide an event-time policy that makes freshness exact; it does not mean freshness is disabled.
- `uncertainty: exact` means the measurement is represented as an exact integer. Uncertain measurements are out of scope for grammar v1 and must not be rounded into this type.

### 3.3 rules

One or more ordinary rules followed by exactly one final default rule. Ordinary rule:

`N clause: ID verdict: PASS|FAIL when: FIELD OP UINT`

The default rule is exactly:

`N clause: default verdict: ABSTAIN when: default`

- Clause identifiers are unique; `default` is reserved.
- Referenced fields must be declared in evidence.
- The field and literal are compared as nonnegative integers in the declared unit; no implicit unit conversion occurs.
- First true ordinary rule wins.
- If an ordinary condition cannot be decided because valid evidence is missing or inconclusive, evaluation stops immediately and returns ABSTAIN attributed to that clause. It MUST NOT continue to a later rule that could PASS. Missing or invalid source authentication is a protocol rejection before evaluation.
- The default rule must be last and cannot be changed to PASS or FAIL.

### 3.4 loop

Exactly one clause:

`1 max_steps: UINT_POSITIVE`

The maximum is a positive integer. A single-step evaluation is represented by `max_steps: 1`. Loop continuation/termination semantics beyond this bound are reserved for a later grammar version; v1 grammar therefore permits only one evaluation step per run.

### 3.5 guarantees

One or more requirement declarations, optionally followed by note declarations:

Requirement:

`N requirement: ID mandatory: true|false`

Note:

`N note: PRINTABLE_ASCII_TEXT`

All requirement identifiers are unique. Notes are non-executable review annotations and are excluded from semantic AST and all verdict computation. Requirement identifiers and mandatory flags are semantic and included in the AST. A requirement is not satisfied merely because it is declared; satisfaction must be supported by separately verified run evidence and grade policy.

## 4. Canonical semantic object

The parser emits the typed object defined in [Contracta v2 Semantic AST v1](contracta-v2-ast-v1.md). It does not preserve source formatting or note text in the semantic object. The AST is serialized as UTF-8 JSON with:
- object keys sorted by Unicode code point (all keys are ASCII in v1);
- no insignificant whitespace;
- strings escaped according to RFC 8259;
- integers in canonical decimal form;
- arrays in source order;
- no duplicate keys, floats, NaN, or infinity.

Canonical bytes are the UTF-8 bytes of that serialization. Hashes use SHA-256 over a domain prefix followed immediately by canonical bytes. The domain prefixes are specified in the AST document.

## 5. Hashes and signature

- Core digest: SHA-256 of `contracta.v2.core.v1:` followed by canonical AST bytes with only `examination_manifest_digest` omitted.
- Manifest digest: SHA-256 of `contracta.v2.manifest.v1:` followed by canonical manifest bytes.
- Final contract digest: SHA-256 of `contracta.v2.contract.v1:` followed by complete canonical AST bytes, including `examination_manifest_digest`.
- Signature message: ASCII bytes `contracta.v2.signature.v1:` followed by the lowercase hexadecimal final contract digest, one LF byte, and the signer identifier's ASCII bytes.

The `hash:` trailer value is the final contract digest. The `sig:` value is an Ed25519 signature over the signature message. The `pub:` value is the raw 32-byte public key in lowercase hex. The `key:` value is SHA-256 of those raw public-key bytes. The verifier compares `key:` with a trust pin obtained out-of-band before trusting the signature.

The examination manifest is canonical JSON with exactly these keys: `contract_core_digest`, `proof_artifact_digest`, `reference_data_digest`, `exam_spec_digest`, `mandatory_profile_digest`, `generator`, and `generator_version`. All digest values use `sha256:<64-lowercase-hex>`; generator uses the identifier production; generator_version is a 1–32 character ASCII token matching [A-Za-z0-9][A-Za-z0-9_.-]{0,31}. The manifest is stored as a separate artifact and its digest is embedded in the AST.

## 6. Stable rejection classes

Implementations map internal failures to stable categories:
`INPUT_ENCODING`, `INPUT_LIMIT`, `LINE_ENDING`, `LEXICAL_ASCII`, `LEXICAL_FORBIDDEN`, `LEXICAL_IDENTIFIER`, `GRAMMAR`, `GRAMMAR_SEQUENCE`, `GRAMMAR_SECTION`, `GRAMMAR_DUPLICATE`, `GRAMMAR_RULE`, `TRAILER_SHAPE`, `TRAILER_ENCODING`, `STATIC_VALIDATION`, `DIGEST_MISMATCH`, `FINGERPRINT_MISMATCH`, `SIGNATURE_INVALID`.

Implementations may attach a line and column, but must not expose language-runtime exception text as the protocol error code.

## 7. Deliberate v1 exclusions

No rational literals, negative quantities, floating-point values, implicit conversions, nested Boolean expressions, arbitrary formulas, external callbacks, free-form executable text, multiple-step loops, dynamic rule generation, or runtime LLM participation. Additions require a new grammar version and new cross-language golden vectors.
