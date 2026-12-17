# Admission-to-attestation lifecycle model (experimental)

**Status:** research prototype; not a normative Contracta 1.10 specification.

This isolated experiment models:

`UNTRUSTED -> {REJECTED | ADMITTED} -> {ABSTAINED | EVALUATED} -> ATTESTED`

`REJECTED` is terminal for an evidence revision. Corrected evidence requires a new run identity and fresh admission. `ABSTAINED` is a valid execution outcome and may itself be attested. A decisive `PASS` or `FAIL` requires a certificate checked for the exact run, contract, evidence, execution and verdict.

## Contents

- `model.py`: immutable Python transition reference.
- `test_model.py`: hostile-transition tests.
- `AdmissionLifecycle.lean`: initial Lean specification of the state, checks and transition obligations.

## Run the Python tests

```bash
python -m unittest -v
```

The reference suite contains 18 tests. It exercises valid PASS/FAIL/ABSTAIN paths, fail-closed admission, missing and unknown admission checks, absent or mismatched certificates, untrusted attestations, stale revisions, nonce replay, corrected evidence, terminal rejection and illegal transition attempts.

## Security boundary and limitations

This is a semantic transition model, not a production security boundary.

1. Python certificate-check and attestation-verification booleans represent trusted verifier outputs. The tests explicitly show that the model itself does not authenticate those booleans: a caller able to construct these objects can forge them. A production boundary must accept verifier-produced opaque results, not caller-supplied flags.
2. The model does not implement canonicalization, SHA-256, Ed25519, trusted-key provisioning, revocation, trusted time, nonce storage or replay-database atomicity.
3. Nonempty identity strings are placeholders for validated canonical identities; digest syntax and revision policy are not implemented here.
4. A signature authenticates a payload under a key; it does not prove physical measurement truth or model adequacy.
5. The Lean file is an initial formal specification, not a compiled or kernel-checked proof. Python/Lean correspondence has not been established.
6. Python dataclasses are not tamper-proof; frozen dataclasses still permit direct construction. The model tests transition rules and release-invariant detection, not adversarial runtime security. It must not be deployed as a verifier.

## Release-gate invariant

For every ATTESTED record:

- admission succeeded;
- admitted identities match attested identities;
- signature, trusted-key and policy checks succeeded;
- if the verdict is PASS or FAIL, the exact decisive certificate was checked successfully;
- if the verdict is ABSTAIN, a certificate is not required, but the ABSTAIN record itself is attested.

A production implementation must make the checker and attestation verifier the only components capable of producing the corresponding verified results.
