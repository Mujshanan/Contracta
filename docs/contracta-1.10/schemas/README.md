# Contracta 1.10 machine-readable schemas

This directory contains the first machine-readable schema draft for the Contracta Judgment Language 1.10 profile.

- `ast.schema.json`: closed top-level canonical AST and typed node shapes.
- `evidence-envelope.schema.json`: caller-supplied primitive evidence only.
- `verifier-attestation.schema.json`: separate verifier-produced gate attestations.

## Trust boundary

The evidence envelope MUST NOT contain derived values or verifier gate values. The verifier attestation is a distinct artifact and MUST be authenticated under an independently configured verifier trust policy. The evaluator derives Gate values only from a verified attestation whose evidence payload digest, contract AST digest, verifier identity, and policy digest match the current execution.

JSON Schema validation is necessary but not sufficient. Implementations MUST additionally enforce duplicate-key rejection before object construction, NFC and identifier rules, exact rational reduction, cross-field numeric ordering, dependency acyclicity, declared derived-range soundness, expression typing/arity, required final unconditional ELSE, and canonical serialization rules.

## Draft limitations

These schemas make the AST and trust-boundary shapes concrete, but do not close the surface grammar, canonical byte encoding, signature message framing, range-analysis proof, or execution-record wire format. In particular, the attestation signature object is a data shape only; CTIS signature coverage and golden vectors remain normative blockers. The schemas are draft and MUST NOT be described as frozen or fully conformant.
