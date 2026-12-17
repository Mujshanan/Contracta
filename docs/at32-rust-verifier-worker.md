# AT-32 Rust verifier worker and nonce-ledger deployment

Status: experimental implementation; not a production service or security certification.

## Components

- `nonce_ledger::NonceLedger` is a SQLite-backed durable replay ledger.
- `verify_execution_provenance_with_sources_typed_and_ledger` verifies the signed run, log, checkpoint, source attestations, evidence-bundle binding, then atomically consumes the complete nonce batch before issuing a typed Rust capability.
- `contracta-verifier` is a single-request Rust worker. It loads trust configuration from a separate file, obtains current time from the operating system, verifies the signed contract and provenance, uses the durable nonce ledger, independently recalculates verdicts, and emits one JSON response.

## Nonce-ledger semantics

SQLite schema version 1 stores:

- source identifier;
- SHA-256 hash of a domain-separated nonce (raw nonce is not stored);
- run identifier and contract digest;
- source-attestation digest;
- consumption timestamp.

A database uniqueness constraint on `(source_id, nonce_hash)` is the cross-process replay barrier. `BEGIN IMMEDIATE` plus a single transaction makes batch consumption atomic: all nonce rows commit, or none do. WAL mode, a 10-second busy timeout, and `synchronous=FULL` are configured. A duplicate or concurrent loser returns `SOURCE_REPLAY`; database errors fail closed as `NONCE_LEDGER_UNAVAILABLE`.

The same source nonce is considered consumed across runs. A crash after ledger commit but before the caller receives a response consumes the challenge without returning a capability. This is an intentional fail-closed availability tradeoff; the caller must obtain a fresh challenge. Retries are not treated as idempotent.

The ledger requires a local filesystem with reliable SQLite locking. Do not put it on NFS or a synchronization folder. Back it up consistently, restrict its parent directory and database/WAL/SHM files to the verifier service identity, and include the database in recovery procedures. The implementation does not itself enforce OS ownership, ACLs, disk encryption, backup integrity, or protection against an administrator replacing the database.

## Worker request

The worker accepts one bounded JSON request on stdin. It contains only lowercase hexadecimal payloads:

- `contract_source_hex`
- `manifest_hex`
- `execution_log_hex`
- `authorization_hex`
- `checkpoint_hex`
- `source_attestations_hex` (array)

It does **not** accept trust fingerprints, source policies, evaluator allowlists, current time, or ledger path from the request. These come from the separately provisioned trust configuration. The configuration is a bounded regular non-symlink file, strict typed JSON, and must be canonical compact JSON. The ledger path must be absolute.

Example configuration shape (values below are placeholders, not usable trust pins):

```json
{"contract_signer_fingerprint":"sha256:REPLACE_WITH_64_LOWERCASE_HEX","authorizer_fingerprint":"sha256:REPLACE_WITH_64_LOWERCASE_HEX","checkpoint_fingerprint":"sha256:REPLACE_WITH_64_LOWERCASE_HEX","allowed_evaluator_versions":["contracta.v2.evaluator.v1"],"evaluator_semantic_version":"contracta.v2.evaluator.v1","source_policies":[{"source_id":"sensor-A","fingerprint":"sha256:REPLACE_WITH_64_LOWERCASE_HEX","quantities":{"displacement":["mm"]},"allowed_methods":["method-v1"],"allowed_calibration_digests":["sha256:REPLACE_WITH_64_LOWERCASE_HEX"],"expected_nonce":"CHALLENGE_FROM_TRUSTED_ISSUER","max_age_seconds":300,"future_skew_seconds":5}],"nonce_ledger_path":"/var/lib/contracta/nonces.sqlite"}
```

Invoke it as:

```sh
contracta-verifier --trust-config /etc/contracta/trust.json < request.json
```

Success returns `ok: true`, contract/run/evidence identity, source count, and recalculated verdicts. Failure returns `ok: false` with a stable error code and message.

## Required process-boundary deployment

The worker binary alone is **not** a security boundary if an untrusted caller can launch it with an arbitrary trust-config path or run it under the same OS identity as the verifier. Deploy it behind a trusted supervisor/service:

1. Run the worker under a dedicated unprivileged OS account with no write access to project files, source keys, or trust configuration.
2. The supervisor hardcodes the executable, trust-config path, and working directory. The caller must not control argv, environment variables, filesystem paths, or the ledger location.
3. Expose only a bounded request/response IPC channel (for example, a Unix-domain socket owned by the verifier account). The client sends payloads, never trust policy.
4. Keep the trust config and ledger outside writable project/repository directories. Restrict config and database/WAL/SHM permissions; authenticate and audit trust-config changes.
5. Do not expose arbitrary file reads, shell commands, plugin loading, dynamic libraries, or arbitrary output paths through this worker.
6. Apply request size, rate, connection, CPU, memory, and wall-clock limits in the supervisor. Fail closed if the worker exits or the ledger is unavailable.
7. Use a trusted OS clock. Clock rollback and host compromise remain deployment risks; a hardware-backed trusted timestamp service is not implemented.
8. Treat a committed nonce as consumed even if the response is lost; obtain a new challenge rather than replaying it.

The current worker is a one-request stdin/stdout process intended to sit behind such a supervisor. A production Unix-socket daemon, peer authentication, service manager unit, key rotation/revocation workflow, and deployment hardening are still outstanding. Do not claim that merely spawning this binary from Python isolates it if both processes run under the same account and the caller can control the arguments or trust files.

## Verification coverage

Rust tests cover persistence across reopening the database, source-scoped nonce uniqueness, atomic rollback of a mixed batch, concurrent consumption with exactly one winner, and integration through the typed provenance verifier. CI additionally compiles the worker and runs all Rust targets.

## Limitations

- SQLite provides local transactional replay prevention, not distributed consensus across independent hosts.
- The ledger does not establish source measurement truth or calibration correctness.
- Nonce challenge issuance and trusted source-policy rotation remain external responsibilities.
- The Python verifier remains a conformance/reference implementation and is not authorized to issue a security capability against hostile same-process code.
- Independent security review and deployment penetration testing remain mandatory.
