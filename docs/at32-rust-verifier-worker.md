# AT-32 Rust verifier worker and nonce-ledger deployment

Status: experimental implementation; not a production service or security certification.

## Components

- `nonce_ledger::NonceLedger` is a SQLite-backed durable replay ledger.
- `verify_execution_provenance_with_sources_typed_and_ledger` verifies the signed run, log, checkpoint, source attestations, evidence-bundle binding, then atomically consumes the complete nonce batch before issuing a typed Rust capability.
- `contracta-verifier` is a Rust verifier worker with single-request stdin/stdout mode and a Linux Unix-domain-socket service mode. It loads trust configuration from a separate file, obtains current time from the operating system, verifies the signed contract and provenance, uses the durable nonce ledger, independently recalculates verdicts, and emits one JSON response.

## Nonce-ledger semantics

SQLite schema version 1 stores:

- source identifier;
- SHA-256 hash of a domain-separated nonce (raw nonce is not stored);
- run identifier and contract digest;
- source-attestation digest;
- consumption timestamp.

A database uniqueness constraint on `(source_id, nonce_hash)` is the cross-process replay barrier. `BEGIN IMMEDIATE` plus a single transaction makes batch consumption atomic: all nonce rows commit, or none do. WAL mode, a 10-second busy timeout, and `synchronous=FULL` are configured. A duplicate or concurrent loser returns `SOURCE_REPLAY`; database errors fail closed as `NONCE_LEDGER_UNAVAILABLE`.

The same source nonce is considered consumed across runs. A crash after ledger commit but before the caller receives a response consumes the challenge without returning a capability. The same applies if downstream verdict recalculation fails after source verification. This is an intentional fail-closed availability tradeoff; the caller must obtain a fresh challenge. Retries are not treated as idempotent. The Linux authenticated socket service now issues 256-bit random one-time challenges. Only the challenge hash is stored. Challenges are source-bound, expire after a caller-selected TTL between 1 and 3600 seconds (default 300), and are consumed atomically with evidence verification. At most 32 unexpired outstanding challenges are allowed per source; expired unused challenges are pruned when a new challenge is issued. A challenge cannot be consumed before its issue time, after expiry, for another source, or more than once. A clock rollback that places verification before issue time fails closed. A lost response after consumption still requires a new challenge.

The ledger requires a local filesystem with reliable SQLite locking. Do not put it on NFS or a synchronization folder. Back it up consistently, restrict its parent directory and database/WAL/SHM files to the verifier service identity, and include the database in recovery procedures. The implementation does not itself enforce OS ownership, ACLs, disk encryption, backup integrity, or protection against an administrator replacing the database.

## Worker request

The verification operation accepts one bounded JSON request on stdin or the authenticated socket. It contains only lowercase hexadecimal payloads:

- `contract_source_hex`
- `manifest_hex`
- `execution_log_hex`
- `authorization_hex`
- `checkpoint_hex`
- `source_attestations_hex` (array)

Challenge issuance is available only through authenticated Linux socket mode (not stdin/stdout). Send one JSON request: `{"operation":"issue_challenge","source_id":"sensor-A","ttl_seconds":300}`. The response returns a 256-bit `nonce`, issue time, and expiry. Deliver that nonce to the trusted measurement source for inclusion in its signed attestation. The verifier derives the candidate nonce from the submitted attestation but accepts it only when the ledger confirms that this exact source-bound challenge was issued, remains unexpired, and has not been consumed. Do not expose challenge issuance or returned nonces to untrusted agents.\n\nIt does **not** accept trust fingerprints, source policies, evaluator allowlists, current time, or ledger path from the request. These come from the separately provisioned trust configuration. The configuration is a bounded regular non-symlink file, strict typed JSON, and must be canonical compact JSON. The ledger path must be absolute. The Linux socket mode also requires an explicit `allowed_client_uids` array; peer UIDs are checked using kernel-provided `SO_PEERCRED`.

Example configuration shape (values below are placeholders, not usable trust pins):

```json
{"contract_signer_fingerprint":"sha256:REPLACE_WITH_64_LOWERCASE_HEX","authorizer_fingerprint":"sha256:REPLACE_WITH_64_LOWERCASE_HEX","checkpoint_fingerprint":"sha256:REPLACE_WITH_64_LOWERCASE_HEX","allowed_evaluator_versions":["contracta.v2.evaluator.v1"],"evaluator_semantic_version":"contracta.v2.evaluator.v1","source_policies":[{"source_id":"sensor-A","fingerprint":"sha256:REPLACE_WITH_64_LOWERCASE_HEX","quantities":{"displacement":["mm"]},"allowed_methods":["method-v1"],"allowed_calibration_digests":["sha256:REPLACE_WITH_64_LOWERCASE_HEX"],"max_age_seconds":300,"future_skew_seconds":5}],"nonce_ledger_path":"/var/lib/contracta/nonces.sqlite","allowed_client_uids":[1001]}
```

Invoke one-shot verification as:

```sh
contracta-verifier --trust-config /etc/contracta/trust.json < request.json
```

For the authenticated Linux service:

```sh
contracta-verifier --serve --trust-config /etc/contracta/trust.json --socket /run/contracta/verifier.sock
```

The service accepts challenge-issuance and verification requests over the socket. Clients must connect using the configured OS UID and close their write side after sending one JSON request.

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

The binary supports both one-request stdin/stdout mode and a Linux Unix-domain-socket service mode. The socket mode uses kernel peer credentials (`SO_PEERCRED`) and allows only UIDs listed in the trusted configuration. Start it with `contracta-verifier --serve --trust-config /etc/contracta/trust.json --socket /run/contracta/verifier.sock`. Clients send one bounded JSON request, then close their write side to delimit the request; the server returns one JSON response. The socket is created with mode `0660`. The server checks peer credentials before starting a worker thread and caps concurrent authorized requests at 16; each connection has 30-second read/write timeouts and an 8 MiB request cap. Challenge issuance uses the same authenticated UID allowlist, and the ledger limits outstanding challenges to 32 per source. The parent directory, group ownership, service identity, and UID allowlist must be configured by the operator. The socket server is a security boundary only when its config, ledger, executable, and parent directory are protected and clients cannot launch another worker with different config. CPU/memory limits and service-manager sandboxing remain deployment responsibilities.

## Verification coverage

Rust tests cover persistence across reopening the database, source-scoped nonce uniqueness, atomic rollback of a mixed batch, concurrent consumption with exactly one winner, random challenge issuance, source binding, expiry/not-before checks, replay rejection, stdin-mode issuance denial, a Unix-socket challenge round trip, kernel peer-UID authentication, and rejection of an unlisted UID. CI additionally compiles the worker and runs all Rust targets.

## Limitations

- SQLite provides local transactional replay prevention, not distributed consensus across independent hosts.
- The ledger does not establish source measurement truth or calibration correctness.
- Challenge issuance is implemented in the Linux service, but the identity/authorization of the physical source that receives each challenge remains an external operational responsibility. Trust-policy rotation remains external.
- The Python verifier remains a conformance/reference implementation and is not authorized to issue a security capability against hostile same-process code.
- Independent security review and deployment penetration testing remain mandatory.

## Example systemd service profile (operator adaptation required)

```ini
[Unit]
Description=Contracta trusted verifier
After=local-fs.target

[Service]
Type=simple
User=contracta
Group=contracta
RuntimeDirectory=contracta
RuntimeDirectoryMode=0750
ExecStart=/usr/local/bin/contracta-verifier --serve --trust-config /etc/contracta/trust.json --socket /run/contracta/verifier.sock
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/contracta /run/contracta
MemoryMax=256M
CPUQuota=100%
TasksMax=64
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The example is a starting point, not a verified deployment manifest. Set `allowed_client_uids` to the exact client service UID(s), ensure the socket group permits only those clients, and ensure `/etc/contracta`, `/var/lib/contracta`, and `/run/contracta` have correct ownership and permissions. Do not add a broad UID such as `0` unless root is intentionally the only authorized client.
