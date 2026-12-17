# CTIS-001A — Byte Encoding Annex

**Status:** Draft normative annex to CTIS-001  
**Profile:** Contracta Judgment Language 1.10

This annex resolves the byte-level details that CTIS-001 requires. If this annex and CTIS-001 differ, this annex controls for field encoding and canonical string escaping.

## 1. Signature message encoding

The signature message is the following byte sequence, in exactly this order:

1. ASCII bytes `contracta.1.10.signature\0` (including the final NUL byte);
2. signer identifier length as unsigned 16-bit big-endian;
3. signer identifier bytes in ASCII;
4. language major as unsigned 32-bit big-endian;
5. language minor as unsigned 32-bit big-endian;
6. formatter major as unsigned 32-bit big-endian;
7. formatter minor as unsigned 32-bit big-endian;
8. contract revision as unsigned 64-bit big-endian;
9. 32 raw bytes of H_source;
10. 32 raw bytes of H_ast.

Signer identifiers longer than 65,535 bytes are invalid; the actual identifier grammar is much narrower and ASCII-only. Integer encodings are unsigned and MUST reject values outside their field width. No separators, terminators, hexadecimal text, or implicit padding are inserted beyond the specified bytes.

The Ed25519 signature is computed over this exact byte sequence.

## 2. Canonical JSON string encoding

Canonical strings MUST be NFC-normalized Unicode scalar sequences encoded as UTF-8.

Within JSON string literals:
- quotation mark is encoded as `\\"`;
- reverse solidus is encoded as `\\\\`;
- U+0000 through U+001F are encoded as lowercase `\\u00xx` escapes;
- all other Unicode scalar values are emitted literally as UTF-8;
- surrogate code points are rejected;
- no optional slash escaping is used.

Object keys are sorted lexicographically by Unicode scalar value sequence after NFC normalization. Two keys that become identical after normalization cause rejection.

## 3. Canonical JSON structure

- Object keys and string values use the string encoding above.
- No whitespace appears outside strings.
- Arrays preserve order.
- Objects use sorted keys.
- No trailing newline is emitted.
- Null and floating-point values are prohibited.
- Calculation integers and rationals use typed canonical decimal-string nodes as defined in CLS-002.
- Structural integer fields are limited to the schema-defined fixed ranges.

## 4. Domain-separated digests

The following byte prefixes are exact ASCII byte sequences:

- source: `contracta.1.10.source\0`
- AST: `contracta.1.10.ast\0`
- key fingerprint: `contracta.1.10.key\0`

H_source is SHA-256 over source prefix concatenated with the exact accepted source bytes.

H_ast is SHA-256 over AST prefix concatenated with canonical AST JSON bytes.

H_key is SHA-256 over key prefix concatenated with the 32 raw public-key bytes.

The prefix is included in the hash input. The displayed digest is `sha256:` plus 64 lowercase hexadecimal characters.

## 5. Trailer syntax

The trailer contains exactly five lines, in this order:

```text
hash_source: sha256:<64 lowercase hex>
hash_ast: sha256:<64 lowercase hex>
sig: ed25519:<128 lowercase hex>
pub: ed25519:<64 lowercase hex>
key: sha256:<64 lowercase hex>
```

There is exactly one LF between lines. No blank line or trailing content follows the final line. The signature trailer is excluded from source_bytes used for H_source; the source body ends immediately before the first trailer line, with the exact preceding line terminator defined by the parser's trailer boundary rule. The parser MUST expose one unambiguous body/trailer split and test it with golden byte fixtures.

## 6. Required unresolved implementation artifact

The exact source-body/trailer boundary and at least one deterministic Ed25519 golden vector MUST be committed before CTIS-001 can be frozen. Implementations MUST NOT invent a boundary convention independently.
