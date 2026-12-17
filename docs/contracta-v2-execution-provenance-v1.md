# Contracta v2 Execution Provenance and Trust Governance (candidate v1)

**Status:** experimental candidate; not normative. Applies only to the v2 execution-log/checkpoint profiles.

## 1. Objective and trust boundary

This profile composes a signed run authorization, a hash-linked execution log, and a signed terminal checkpoint. It requires two distinct trust roles:

- **Run authorizer:** approves a specific contract, run identity, evaluator semantic version, and evidence-bundle digest before execution.
- **Execution attestor:** signs the terminal checkpoint after the log is closed.

The verifier receives both SHA-256 fingerprints and the evaluator-version allowlist through an independent policy channel. Envelopes cannot supply or modify their own trust policy.

A signature authenticates the statement made by a key holder. It does not establish scientific validity, evaluator correctness, measurement truth, or completeness of events that the signer failed to record.

## 2. Run authorization record

Canonical ASCII JSON object with exactly these fields:

- \`protocol_version\`: \`contracta.v2.run-authorization.v1\`
- \`authorization_id\`: nonempty identifier
- \`run_id\`: nonempty run identity
- \`contract_digest\`: canonical SHA-256 digest
- \`evaluator_semantic_version\`: nonempty semantic version identifier
- \`evidence_digest\`: canonical SHA-256 digest of the authorized evidence bundle
- \`authorizer_fingerprint\`: SHA-256 fingerprint of the raw Ed25519 key
- \`public_key\`: raw 32-byte Ed25519 key, lowercase hex
- \`signature\`: 64-byte Ed25519 signature, lowercase hex

Signature message:

\`\`\`
UTF8("contracta.v2.run-authorization.v1:")
|| CanonicalJSON(authorization with signature omitted)
\`\`\`

The external authorizer trust pin MUST match both the record fingerprint and the hash of the embedded key. The embedded key is not a trust anchor.

## 3. Verification order

1. Verify the complete execution log's canonical records, sequence, and hash chain.
2. Parse and canonicalize the authorization record; reject duplicate/unknown/missing fields and noncanonical bytes.
3. Verify its key fingerprint against the independently supplied authorizer pin.
4. Verify its Ed25519 signature.
5. Require the evaluator semantic version to be in the verifier's externally supplied allowlist.
6. Require authorizer and checkpoint trust pins to be distinct.
7. Require every log record to match the authorization's run ID, contract digest, evaluator semantic version, and evidence-bundle digest.
8. Verify the signed terminal checkpoint using the independently supplied checkpoint trust pin.
9. Return a verified provenance summary only if every step succeeds.

The execution-attestation key MUST be distinct from the run-authorizer key by default. Deployments requiring a shared key are nonconforming to this candidate profile and need a separately reviewed exception profile.

## 4. External trust policy

The verifier's policy input contains, at minimum:

- trusted run-authorizer fingerprint;
- trusted execution-attestor fingerprint;
- allowlisted evaluator semantic versions.

This policy is provisioned out-of-band and is not accepted from the authorization, log, or checkpoint. A production trust service MUST define key owner, role, activation, expiry, revocation, compromise response, and historical verification policy. Static fingerprints alone do not implement rotation or revocation.

No wall-clock validity is inferred. Trusted timestamping and key-status-at-signing-time are deferred.

## 5. Assurance and non-claims

Source envelopes and evidence-bundle verification are now specified in the experimental [Signed Source Attestation v1](contracta-v2-source-attestation-v1.md) profile. That verifier authenticates source statements against external source-key policy, checks declared quantity/unit, method, calibration, nonce and freshness policy, and binds the sorted attestation digests into the run evidence digest and every execution record. It does not establish source independence, physical measurement truth, calibration correctness, or hardware integrity.

The profile also cannot prove that the signer included every event that should have been logged. It authenticates the supplied, committed prefix only.

A valid two-key chain means:
- a trusted run-authorizer approved the bound run identity and declared evaluator/evidence identity;
- the supplied records are internally consistent with that authorization;
- a separately trusted execution-attestor signed the terminal boundary.

It does **not** mean the evaluator was correct or the measurements were true.

## 6. Stable rejection categories

- \`PROVENANCE_ENCODING\`
- \`PROVENANCE_CANONICALIZATION\`
- \`PROVENANCE_SCHEMA\`
- \`PROVENANCE_TRUST\`
- \`PROVENANCE_KEY\`
- \`PROVENANCE_SIGNATURE\`
- \`PROVENANCE_POLICY\`
- \`PROVENANCE_ROLE_SEPARATION\`
- \`PROVENANCE_BINDING\`

These are protocol rejections, not PASS/FAIL/ABSTAIN verdicts.

## 7. Conformance vectors

Python and Rust consume the same fixture catalogue. It includes a valid two-key run and exact rejection-category vectors for signature tampering, authorizer trust-pin mismatch, evaluator allowlist failure, and role-key collision.

The fixture private keys are public test material only. They MUST never be deployed.

## 8. Deferred requirements

Before production or normative status:
- source-key rotation/revocation, trusted timestamping, durable nonce consumption, calibration-chain validation and hardware attestation;
- key lifecycle and revocation service;
- trusted timestamping and replay/nonce policy;
- evidence-bundle manifest schema and deterministic digest algorithm;
- checkpoint binding of final verdict, assurance grade, evaluator identity, and termination reason;
- independent evaluator recomputation and Lean correspondence;
- external security review and parser differential/fuzz testing.
