# CLS-004 — Contracta 1.10 Versioning and Compatibility

**Status:** Draft normative specification  
**Profile:** Contracta Judgment Language 1.10

## 1. Version dimensions

Contracta MUST distinguish:
- language_version: syntax and semantic rules;
- formatter_version: deterministic surface rendering profile;
- contract_revision: revision of one named contract;
- canonicalization_profile: AST/source serialization protocol;
- evaluator_profile: deterministic execution semantics and resource profile.

These dimensions MUST NOT be collapsed into one version token.

Language and formatter versions use integer pairs. Contract revision is a positive integer.

## 2. Version token syntax

A version token is `major.minor`, with a canonical nonnegative major integer and exactly two minor digits.

The token is parsed into a pair, never a decimal number.

Examples:
- 1.10 > 1.09;
- 1.09 > 1.00;
- 1.1 is invalid;
- 1.100 is invalid.

## 3. Compatibility classes

A patch clarification that does not change accepted inputs, AST meaning, evaluation, canonicalization, trust, or verdict semantics MAY be published as errata without changing language version.

A backward-compatible additive feature that does not reinterpret any previously valid contract increments the minor version. A conforming v1.10 implementation MUST reject unknown syntax and unknown AST nodes rather than guessing.

A change that alters accepted syntax, AST interpretation, arithmetic, evaluation order, verdict behavior, canonicalization, signature meaning, or trust semantics in a way that can change existing judgments is breaking and requires a new major version.

Version 2.00 is reserved for the first breaking language release. Square root, wider conditional logic, new control flow, and any change to first-match semantics are excluded from 1.10 and require separate compatibility analysis.

## 4. Contract revisions

A contract revision changes when its authored semantic content or identity-bearing policy changes. A changed threshold, evidence range, dependency, precondition, rule order, guarantee, or signer identity requires a new semantic digest and signature.

A formatter-only re-render may preserve the semantic digest but changes the exact source digest and formatter version. It MUST NOT be represented as an unchanged source artifact.

Prior verdicts remain bound to the exact source/AST/evidence/evaluator identities that produced them. A new contract revision does not retroactively rewrite prior records.

## 5. Compatibility and verification

A verifier MUST know the exact language, formatter, canonicalization, signature, and evaluator profiles required by the signed document.

Unsupported versions are rejected. A verifier MUST NOT silently downgrade to an earlier profile or interpret an unknown minor version as the nearest supported version.

A historical verifier MAY verify a historical record under its declared profile, provided the necessary trust and revocation context is available. Historical verification does not imply that the contract is currently authorized for new executions.

## 6. Migration from existing repository profiles

The repository currently contains Contracta Core Wire v1 and the experimental SC-01 signed-contract profile. Contracta Judgment Language 1.10 is a distinct profile.

The profiles MUST remain explicitly namespaced until a separate compatibility standard proves that their ASTs, verdict models, evidence semantics, canonicalization, and trust models are equivalent.

In particular:
- Core Wire v1's order-independent verdict aggregation is not equivalent to Judgment Language 1.10's first-match rule semantics.
- Core Wire v1's verdict set includes OUT_OF_ENVELOPE and INVALID_EVIDENCE; Judgment Language 1.10 uses REJECT for contract admission failures and PASS/FAIL/ABSTAIN for judgments.
- SC-01's five-section grammar is not the six-section 1.10 grammar.
- Existing Core Wire v1 canonicalization MUST NOT be silently changed by this profile.

Adapters between profiles require explicit loss analysis and MUST NOT claim semantic equivalence by name alone.

## 7. Deprecation

No existing repository profile is deprecated by the publication of this document. Deprecation requires a separate decision record, migration plan, test evidence, and explicit user approval.

## 8. Conformance

A conforming implementation MUST reject malformed version tokens, bind all relevant version dimensions into the semantic identity or execution profile as specified, reject unsupported profiles, and preserve historical record identity.
