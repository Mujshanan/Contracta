# CLS-001 — Contracta 1.10 Surface Language

**Status:** Draft normative specification  
**Profile:** Contracta Judgment Language 1.10  
**Normative terms:** MUST, MUST NOT, SHOULD, SHOULD NOT, MAY

## 1. Scope

CLS-001 specifies the signed human-readable surface for Contracta 1.10. The surface is parsed into the canonical AST specified by CLS-002. The surface is not evaluated directly.

Contracta 1.10 is a restricted judgment language. It is not a general-purpose programming language, workflow engine, solver, or evidence-measurement system.

## 2. Document structure

A document MUST contain exactly these six sections, in this order:

| Section ID | Name | Purpose |
|---|---|---|
| 0 | definitions | Types, permitted transforms, and preconditions |
| 1 | identity | Contract identity and version profile |
| 2 | evidence | Primitive and derived evidence declarations |
| 3 | rules | Ordered judgment predicates |
| 4 | loop | Bounded execution policy |
| 5 | guarantees | Declarative obligations and limitations |

The document MUST begin with `§ CONTRACT` and end with `§ END CONTRACT`.

Each section MUST have one header of the form `§n.00`. Clauses MUST be sequentially numbered `¶n.01`, `¶n.02`, and so on. Each section MUST end with exactly one seal clause `¶n.‡`. The seal MUST be the final clause in that section.

The section identifier and section name MUST agree. Missing, repeated, reordered, or unknown sections cause REJECT.

## 3. Character and line profile

The document MUST be strict UTF-8 without BOM. Signed source MUST use LF line endings. CR, CRLF, tabs, NUL, control characters, bidi controls, zero-width format characters, and trailing spaces are rejected.

Identifiers use ASCII only. Text values that are part of the semantic AST MUST be valid UTF-8 and NFC-normalized; normalization collisions are rejected. The formatter MUST NOT normalize or silently repair malformed input.

The closed structural glyph lexicon is:

`§ ¶ ├ └ ─ ╠ ╚ — → ± @ ◐ ✗ ✓ ‡`

The ASCII tokens and punctuation explicitly defined by the grammar are also permitted. Any unrecognized presentation glyph in signed syntax is rejected. Verdict glyphs map to semantic tokens and are not themselves verdict semantics.

Alignment spaces are presentation only. The parser MUST determine columns from tokens and grammar, never from visual column position. Humans and AI systems MUST NOT be required to hand-align signed text.

## 4. Surface conventions

### 4.1 Name-first declarations

A declaration begins with its clause name, followed by the definition or expression, then an optional transform, then an optional range.

The formatter owns alignment. Whitespace MUST NOT change meaning.

### 4.2 Transform notation

The pipe transform `→` is syntactic sugar for a function application:

- `x → sum` means `sum(x)`.
- `x → count` means `count(x)`.
- `x → max_of` means `max_of(x)`.
- `x → percent y` means `percent(x,y)`.
- `x → ratio y` means `ratio(x,y)`.

Equivalent function and pipe forms MUST produce identical AST nodes.

### 4.3 Accumulation notation

A line beginning with `± term` adds the term to the immediately preceding expression in the same declaration. Consecutive accumulation lines are folded left-to-right into one addition expression before the trailing range is attached.

Accumulation cannot cross a declaration boundary, section boundary, or seal.

### 4.4 Arrays

The `@` sigil declares an ordered, flat, bounded array. The declaration MUST specify an element type, element bounds, and minimum and maximum cardinality.

V1.10 permits only arrays of primitive Int values. Nested arrays, arrays of arrays, and arrays of derived values are rejected.

Array order is significant for payload identity. Duplicate values are permitted unless a contract-specific rule says otherwise.

### 4.5 Verdict glyphs

- `✓ PASS` maps to PASS.
- `✗ FAIL` maps to FAIL.
- `◐ ABSTAIN` maps to ABSTAIN.

The glyph and token MUST agree. A mismatch is REJECT.

## 5. Version tokens

Language and formatter versions are integer pairs, not decimal numbers.

The canonical token grammar is:

`major.minor`

where major is a canonical nonnegative integer without leading zeros, and minor is exactly two decimal digits.

Examples:
- `1.10` maps to `[1,10]`.
- `1.09` maps to `[1,9]`.
- `1.1` is invalid.
- `01.10` is invalid.
- `1.100` is invalid.

The identity section MUST declare:
- `language_version`
- `formatter_version`
- `contract_revision`

A contract revision is a positive integer. A contract content change increments the revision according to the repository's revision policy, changes the semantic digest when meaning changes, and requires a new signature.

A formatter-only change MAY preserve the semantic digest but MUST change the source digest and formatter identity. A semantic change MUST change the semantic AST digest. Breaking language changes require major version 2.00 or later. Version 2.00 is reserved for the first breaking language change; it is not a mechanism for silently extending v1.10.

## 6. Grammar skeleton

The following is the structural grammar. CLS-002 defines the typed declaration and expression grammar.

```ebnf
document       = "§ CONTRACT", newline,
                 definitions, identity, evidence, rules, loop, guarantees,
                 "§ END CONTRACT" ;

section        = section_header, clause, { clause }, seal ;
section_header = "§", section_id, ".00", branch, section_name ;
clause         = "¶", section_id, ".", clause_number, branch, clause_body ;
seal           = "¶", section_id, ".‡", seal_branch, seal_body ;

definitions    = section("0", "definitions") ;
identity       = section("1", "identity") ;
evidence       = section("2", "evidence") ;
rules          = section("3", "rules") ;
loop           = section("4", "loop") ;
guarantees     = section("5", "guarantees") ;
```

A conforming parser MUST consume the entire input. It MUST NOT recover from unknown tokens, silently discard clauses, or accept trailing content.

## 7. Comments and documentation

Inline comments are forbidden in signed source. A hash character is reserved for the signature trailer and MUST NOT start a comment.

Explanatory documentation MAY be stored separately and bound to the semantic contract digest. Documentation is non-semantic unless a future profile explicitly declares otherwise.

## 8. Signature trailer

A signed document MUST contain exactly one trailer with the fields specified in CTIS-001. Placeholder values, uppercase hex where lowercase is required, duplicate trailer fields, extra trailer lines, and malformed lengths are rejected.

## 9. Conformance

A parser conforms to CLS-001 only if it:
1. accepts all valid positive surface fixtures;
2. rejects all malformed, duplicate, reordered, unsupported, and trailing-input fixtures;
3. produces the same normalized AST as the reference parser;
4. preserves rule and array order;
5. does not use whitespace alignment as semantics;
6. rejects unsupported glyphs and inline comments.

See CTS-001 for the mandatory vector catalogue.
