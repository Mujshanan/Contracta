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
- `max_age_seconds`: nonnegative signed-64-bit integer;
- `future_skew_seconds`: nonnegative signed-64-bit integer.

The verifier obtains current time from its trusted execution environment. Booleans, floats, negative values, and values outside the signed-64-bit domain MUST be rejected for timestamps and freshness limits. Python and Rust use the same error categories for these boundaries.

### 3.1 Challenge issuance and consumption

The Linux Rust verifier service exposes challenge issuance only through its authenticated Unix-domain socket. A client requests a challenge for a configured `source_id`; the service generates 32 random bytes, returns the nonce once, and stores only a domain-separated hash with issue and expiry times. TTL is bounded to 1–3600 seconds, defaulting to 300 seconds. At most 32 outstanding unexpired challenges are allowed per source.

The nonce is delivered to the measurement source through a separately trusted channel and included in its signed attestation. The verifier derives the candidate nonce from the signed envelope, checks source identity and signature, then atomically consumes the matching unexpired challenge in the SQLite ledger before issuing a verified capability. The challenge is source-bound and single-use. Unknown, reused, expired, not-yet-valid, and wrong-source challenges MUST fail closed. A lost response after commit consumes the challenge; the caller must obtain a new one.

Challenge issuance is disabled in stdin/stdout mode. The socket service authorizes clients using kernel peer UID credentials and a configured allowlist. This does not authenticate the physical source or secure delivery of the challenge to it; those remain deployment responsibilities. The Python verifier remains a reference/conformance implementation, not the replay-prevention security authority.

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
6. Check run/contract binding, source-bound challenge validity/consumption and freshness window.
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

This candidate does not yet implement source-key rotation/revocation, hardware-backed trusted timestamping, calibration-certificate chain validation, sensor hardware attestation, or multi-source quorum/independence. The SQLite nonce/challenge ledger is an experimental local single-host mechanism, not distributed consensus. Production use requires protected service identity, database/backup controls, clock rollback policy, authenticated trust-store lifecycle, and independent deployment review. It does not assign a higher assurance grade merely because a signature verifies.
