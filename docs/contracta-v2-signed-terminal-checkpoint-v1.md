# Contracta v2 Signed Terminal Checkpoint (candidate v1)

**Status:** experimental implementation profile; pending normative review.

A terminal checkpoint authenticates the committed execution-log prefix. Its canonical JSON object contains exactly:

- `protocol_version`: `contracta.v2.execution-checkpoint.v1`
- `run_id`: execution run identity
- `contract_digest`: contract identity
- `record_count`: positive number of records
- `final_step_index`: zero-based final sequence index; must equal record_count - 1
- `final_closure_digest`: final record's verified closure digest
- `signer_fingerprint`: SHA-256 fingerprint of the raw Ed25519 public key
- `public_key`: 32-byte public key, lowercase hex
- `signature`: 64-byte Ed25519 signature, lowercase hex

The signature is Ed25519 over:

```
UTF8("contracta.v2.execution-checkpoint.v1:")
|| CanonicalJSON(checkpoint with signature omitted)
```

The verifier first verifies the complete supplied log chain, then checks that every record has the checkpoint's run ID and contract digest and that count, final index, and final closure match. It checks that the embedded fingerprint hashes the included public key, and independently compares that fingerprint with a trust pin supplied out-of-band by the caller. Only then is the signature verified.

Stable rejection categories: CHECKPOINT_ENCODING, CHECKPOINT_CANONICALIZATION, CHECKPOINT_SCHEMA, CHECKPOINT_MISMATCH, CHECKPOINT_KEY, CHECKPOINT_TRUST, CHECKPOINT_SIGNATURE.

**Security boundary:** this authenticates the prefix and detects truncation relative to the signed checkpoint. It cannot prove that the signer included every event that should have been logged, nor that the signer was authorized unless the external trust-pin distribution is secure. The deterministic private seed used to produce the public test vector is test-only and must never be used for production signing. Production key custody, rotation, revocation, and checkpoint policy remain separate governance requirements.
