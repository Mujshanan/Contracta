# Contracta v2 Signed Source Attestations and Evidence Bundles (candidate v1)

**Status:** experimental candidate; not normative.

## 1. Purpose and limits

This profile authenticates source statements and binds their exact digests into a deterministic evidence-bundle identity. It does not prove that a sensor was physically connected, correctly installed, uncompromised, calibrated in practice, or truthful. Those remain assurance assumptions requiring operational controls and independent checks.

Source verification is a protocol gate before evaluation. Missing, malformed, untrusted, stale, replayed, or policy-incompatible source attestations MUST NOT be treated as evidence supporting PASS.

## 2. Signed source-attestation envelope

Canonical ASCII JSON with exactly these fields:

- \`protocol_version\`: \`contracta.v2.source-attestation.v1\`
- \`attestation_id\`, \`source_id\`, \`evidence_id\`: nonempty identifiers
- \`source_fingerprint\`: SHA-256 of the raw Ed25519 public key
- \`run_id\`, \`contract_digest\`: execution and contract binding
- \`quantity\`, \`unit\`: typed measurement identity
- \`value_decimal\`, \`uncertainty_decimal\`: canonical nonnegative decimal strings (no binary floating point)
- \`measured_at_unix\`: nonnegative integer timestamp
- \`calibration_digest\`: digest of the calibration artifact
- \`method_id\`: measurement-method identifier
- \`nonce\`: externally issued single-use challenge
- \`public_key\`, \`signature\`: raw Ed25519 public key and signature in lowercase hex

Signature message:

\`\`\`
UTF8("contracta.v2.source-attestation.v1:")
|| CanonicalJSON(attestation with signature omitted)
\`\`\`

The source key is trusted only when its fingerprint matches the verifier's external source policy. Embedded key material is never a trust anchor.

## 3. External source policy

For each source identity, the verifier receives an independently provisioned policy containing:
- trusted fingerprint;
- allowed quantity/unit pairs;
- allowed measurement methods;
- allowed calibration digests;
- maximum measurement age and permitted future clock skew;
- expected nonce issued for the current run.

The verifier also receives a trusted current-time value and a set of already-consumed nonces. Nonce consumption MUST be committed atomically by the caller after successful verification; a stateless verifier cannot guarantee global replay prevention. The expected nonce must be fresh and scoped to a run. Production deployment still needs trusted time and a durable nonce registry.

## 4. Evidence bundle identity

Each source attestation digest is:

\`\`\`
SHA256(
  UTF8("contracta.v2.source-attestation.v1:")
  || CanonicalJSON(attestation with signature omitted)
)
\`\`\`

Sort attestation digests lexicographically and reject duplicates. The bundle manifest is the canonical object:

\`\`\`json
{"protocol_version":"contracta.v2.evidence-bundle.v1","run_id":"...","contract_digest":"sha256:...","attestation_digests":["sha256:..."]}
\`\`\`

The evidence digest is SHA-256 of the bundle domain prefix followed by canonical manifest bytes. The signed run authorization and every execution-log record MUST carry this exact evidence digest. Every log record's \`source_attestations\` list MUST equal the sorted verified digest list.

## 5. Verification sequence

1. Verify run authorization, evaluator allowlist, log chain and terminal checkpoint.
2. Parse each source envelope with duplicate-key, exact-schema, canonical-byte and encoding checks.
3. Match source identity and key fingerprint against external source policy.
4. Verify Ed25519 signature.
5. Validate quantity/unit, method and calibration policy.
6. Check run/contract binding, expected nonce, consumed-nonce state and freshness window.
7. Compute each attestation digest and the deterministic bundle digest.
8. Require the bundle digest to equal the run authorization and every log record.
9. Require each log record's source references to equal the exact verified attestation set.

Only then return verified source claims. These claims are authenticated statements, not independently established physical facts.

## 6. Rejection categories

- \`SOURCE_ENCODING\`
- \`SOURCE_CANONICALIZATION\`
- \`SOURCE_SCHEMA\`
- \`SOURCE_BINDING\`
- \`SOURCE_POLICY\`
- \`SOURCE_TRUST\`
- \`SOURCE_KEY\`
- \`SOURCE_SIGNATURE\`
- \`SOURCE_CALIBRATION\`
- \`SOURCE_FRESHNESS\`
- \`SOURCE_REPLAY\`
- \`SOURCE_MISSING\`
- \`SOURCE_BUNDLE_BINDING\`
- \`SOURCE_LOG_BINDING\`

These are protocol rejections, not runtime verdicts.

## 7. Conformance and limitations

Python and Rust consume the same deterministic fixture and exact-category negative vectors. Fixture signing keys are public test material and MUST NOT be used in deployments.

This candidate does not yet implement source-key rotation/revocation, trusted timestamping, calibration-certificate chain validation, sensor hardware attestation, multi-source quorum/independence, or atomic nonce storage. It does not assign a higher assurance grade merely because a signature verifies.
