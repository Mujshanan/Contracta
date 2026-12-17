# Contracta v2 Semantic AST v1

**Status:** Proposed typed intermediate representation for Text Grammar v1.

## 1. Root object

The root object has exactly these members:

```json
{
  "protocol": "contracta",
  "version": 2,
  "identity": {
    "contract_id": "demo_contract",
    "signer_id": "owner",
    "tier": "L0",
    "examination_manifest_digest": "sha256:<64-lowercase-hex>"
  },
  "evidence": [
    {
      "field_id": "curr_norm",
      "quantity_type": "nat",
      "unit": "count",
      "lower": 0,
      "upper": 1000000,
      "source_id": "solver",
      "freshness_ms": 1000,
      "uncertainty": "exact"
    }
  ],
  "rules": [
    {
      "clause_id": "pass_small",
      "verdict": "PASS",
      "condition": {
        "kind": "compare",
        "field_id": "curr_norm",
        "operator": "<=",
        "value": 100
      }
    },
    {
      "clause_id": "default",
      "verdict": "ABSTAIN",
      "condition": {
        "kind": "default"
      }
    }
  ],
  "loop": {
    "max_steps": 1
  },
  "guarantees": [
    {
      "requirement_id": "deterministic_evaluator",
      "mandatory": true
    }
  ]
}
```

The example digest placeholder is explanatory and is not a valid fixture value.

## 2. Types and invariants

- `protocol` is the literal `contracta`; `version` is integer 2.
- `contract_id`, `signer_id`, field IDs, source IDs, clause IDs, unit IDs, and requirement IDs use the grammar identifier production.
- `tier` is exactly one of `L0`, `L1`, `L2`, `L3`, `L4`.
- `examination_manifest_digest` is a lowercase SHA-256 digest with the `sha256:` prefix.
- Evidence field IDs are unique; bounds are nonnegative signed-63-bit integers and `lower <= upper`.
- Rule clause IDs are unique. Exactly one default exists, it is last, and it is the pair (`ABSTAIN`, `default`).
- Ordinary rules use only `PASS` or `FAIL` and one comparison against a declared evidence field.
- `max_steps` is an integer in [1, 2^63-1].
- Requirement IDs are unique.
- Notes are prohibited in signed Text Grammar v1; review annotations belong in a separately hashed manifest artifact.
- All object members are required unless explicitly stated otherwise; unknown members reject.

## 3. Canonical JSON

Serialize the AST as RFC 8259 JSON with sorted object keys, no insignificant whitespace, UTF-8 encoding, no BOM, no duplicate keys, no floating-point numbers, and no non-finite values. Preserve array order. Use the shortest decimal representation of every integer. Escape quotation mark, reverse solidus, and control characters as required by JSON; the AST's identifier/value profile otherwise remains ASCII.

The exact property order in the human-readable example is not significant. The canonical byte stream sorts keys lexicographically at every object level.

## 4. Domain separation

Let `C` be canonical AST bytes.

- `core_digest = SHA256(ASCII("contracta.v2.core.v1:") || C_core)`, where `C_core` is the same AST with only `identity.examination_manifest_digest` omitted.
- `manifest_digest = SHA256(ASCII("contracta.v2.manifest.v1:") || canonical_manifest_bytes)`.
- `contract_digest = SHA256(ASCII("contracta.v2.contract.v1:") || C)`.

The manifest digest in the AST must equal the digest of the separately supplied canonical manifest. The manifest's `contract_core_digest` must equal the recomputed core digest. The parser can construct the AST before these checks; signature verification is a later authorization stage.

## 5. Evaluation semantics

Evaluation receives only:
1. a signature-verified, trust-pinned, immutable contract AST;
2. a validated evidence map whose provenance and source policies have been checked independently;
3. a versioned deterministic evaluator profile.

For each ordinary rule in array order:
- evaluate the integer comparison if its field has a valid value;
- if true, return that rule's PASS or FAIL;
- if false, continue;
- if unavailable/inconclusive under otherwise valid provenance, stop immediately and return ABSTAIN attributed to that clause. Later rules MUST NOT be evaluated after an unknown condition.

The default rule always yields ABSTAIN. Thus every valid evaluation has a deciding clause, including an ABSTAIN. Invalid signatures, malformed evidence encodings, invalid provenance, invalid units, or out-of-envelope values are rejected before evaluation and do not produce a verdict.

A field outside its declared inclusive interval is an evidence-validation failure, not a normal comparison result. The evaluator does not clamp, round, substitute, or infer a value.

## 6. Assurance grade

The AST does not contain an assurance grade or choose one. The grade is derived after evaluation from a separately versioned grade policy and verified run evidence. The result binds the grade-policy digest and the satisfied/missing requirement identifiers. Verdict and grade are orthogonal.

## 7. Signature boundary

No public API may sign an arbitrary caller-constructed AST. The signing path accepts source bytes, parses and statically validates them, checks the manifest binding, computes canonical bytes and digests internally, and then signs. The verification path reparses the original source, reconstructs the same canonical AST, checks the external trust pin, verifies the signature, and returns an opaque/immutable verified object that owns its canonical bytes. If a language cannot enforce deep immutability, evaluation must revalidate the owned canonical bytes rather than trust a mutable object graph.
