# AT-32 Security Review — 2026-12-17

Status: **source-level adversarial review; prototype mitigations implemented and CI-verified; NOT independent security sign-off**  
Branch: `contracta-v2/parser-catalog-alignment`  
Scope: capability forgery, trust-pin substitution, evidence replay, cross-language verdict divergence.

## Executive result

AT-32 is **not ready for production security certification**. The signed-envelope checks and the independent verdict-recalculation path provide useful integrity and consistency checks, but several trust assumptions remain caller-controlled or process-local.

One concrete Python/Rust policy-selection divergence was found and fixed in this review: duplicate source-policy identifiers previously selected the last policy in Python and the first policy in Rust. Both implementations now reject duplicate or empty source-policy identifiers with `SOURCE_POLICY`, with regression tests in both suites.

## Findings

### F-AT32-01 — Python evidence capability is forgeable in-process

**Severity: Critical if Python is treated as a security boundary; otherwise High architectural limitation.**

`VerifiedEvidenceBundle` exposes a callable constructor and class attribute `_seal`. A caller can invoke `VerifiedEvidenceBundle(attacker_data, VerifiedEvidenceBundle._seal)`. The backing `_data` dictionary is also mutable and directly accessible. The current tests themselves construct bundles this way and mutate `_data`.

The `type(...)` check in `recalculate_execution_log` therefore proves only that the object has the expected Python class, not that the verifier created it. The README correctly warns that this is not a security boundary against hostile code in the same interpreter.

**Mitigation implemented:** Do not expose Python's typed bundle as an authorization boundary in a hostile plugin/agent process. The Rust `contracta-verifier` worker now performs contract verification, source/run/checkpoint verification, durable nonce consumption, and verdict recalculation inside Rust. Linux service mode accepts Unix-domain-socket requests only from configured kernel peer UIDs. The Python implementation remains forgeable and reference-only. The Rust worker is not a complete production security boundary until deployed under a dedicated OS identity with protected config/ledger/executable paths and independent service review.

### F-AT32-02 — Trust pins are caller-supplied policy, not self-authenticating configuration

**Severity: High integration risk.**

The verifier correctly compares embedded signer keys against the supplied authorizer, checkpoint, source, and contract trust fingerprints. It does not establish that the caller obtained those fingerprints from a trusted channel. If an integration derives a “trusted” pin from the same untrusted envelope, manifest, agent response, or mutable project file being verified, an attacker can substitute both key and pin.

No cryptographic bypass was observed in the inspected pin-comparison paths. The unresolved issue is trust-root provisioning, persistence, authorization, rotation, revocation, and auditability.

**Mitigation implemented:** The Rust worker request schema contains no trust pins or policies. It loads them from a separate bounded, regular, non-symlink, canonical JSON config file; duplicate map keys are rejected by canonical round-trip. The supervisor must hardcode the config path. This does not itself authenticate deployment-time config updates: an independently administered, permission-protected, audited trust-store lifecycle is still required.

### F-AT32-03 — Nonce replay prevention is not durable or atomic

**Severity: Mitigated in the Rust service prototype; production gate remains open pending deployment review.**

Source verification checks the externally configured `expected_nonce` and rejects values listed in `consumed_nonces`. It also rejects duplicate nonces within one verifier invocation. However, `consumed_nonces` is a caller-provided snapshot; verification does not atomically reserve or persist a nonce. The end-to-end tests pass an empty consumed-nonce collection. The same still-valid signed attestation can therefore be submitted again if the caller again supplies an empty/stale set and the run/contract bindings remain the same.

The run/contract binding prevents simple cross-run substitution, but does not provide one-time-use semantics. A static expected nonce is not a substitute for durable consumption.

**Remediation implemented:** Rust now provides a SQLite ledger with a unique `(source_id, nonce_hash)` key, `BEGIN IMMEDIATE` atomic batch insertion, WAL, `synchronous=FULL`, persistence across reopen, duplicate rejection, rollback on mixed batches, and concurrent-consumer tests. The Linux authenticated socket service now issues 256-bit random challenges, persists only challenge hashes, binds them to source IDs, enforces TTL and not-before checks, caps outstanding challenges at 32 per source, and consumes each challenge atomically with evidence verification before issuing a capability. Challenge issuance is disabled in stdin/stdout mode. A lost response after commit intentionally consumes the challenge; callers must obtain a fresh one. The Python verifier still has caller-supplied replay state only. Production use remains gated on a dedicated service identity, protected local database path/backups, trusted source-to-challenge delivery, clock policy, and independent deployment review.

### F-AT32-04 — Cross-language policy ambiguity found and fixed

**Severity: High correctness/security impact; remediation committed and CI verified.**

Python built a dictionary from source policies, silently keeping the **last** policy for a duplicate `source_id`. Rust selected the **first** matching policy. Conflicting duplicate entries could therefore cause Python and Rust to verify the same source attestation under different trust policy content.

**Fix:** Both implementations now reject empty or duplicate `source_id` values before selecting any policy. Python and Rust regression tests assert `SOURCE_POLICY`. Latest CI passed on `e9a2963f5c5ebcdb39e675b941ab680b65e7669e` (Python: 60 tests; Rust: 48 tests across targets, including challenge lifecycle, authenticated IPC round-trip, and peer-UID denial tests).

### F-AT32-05 — Numeric and malformed-policy parity still needs a dedicated boundary catalogue

**Severity: Medium; potential verdict/acceptance divergence.**

The inspected implementations use different numeric domains and conversion APIs in places: Python integers are arbitrary precision, while Rust uses bounded `i64`/`u64` accessors. AT-32 already aligns oversized natural-number verdict inputs to `EVAL_EVIDENCE_RANGE`, but this does not prove parity for every timestamp, sequence, bound, or malformed trusted-policy value. For example, source-attestation measurement timestamps are checked as Python nonnegative integers but as Rust signed 64-bit integers. Malformed freshness-policy types may also fail differently.

**Disposition:** Extend shared vectors to cover values at and beyond `i64::MAX` and `u64::MAX`, booleans-as-integers, negative and fractional timestamps, malformed/missing freshness limits, duplicate attestations, and canonicalization edge cases. Duplicate source-policy IDs are now rejected identically by Python and Rust. Require both implementations to return the same acceptance/rejection result and stable error category.

## Controls observed working in inspected paths

- Source, authorization, and checkpoint signatures are verified against externally supplied fingerprints; embedded public keys are fingerprint-checked.
- Authorizer and checkpoint signer roles are required to use distinct trust pins/keys.
- Authorization binds run ID, contract digest, evaluator semantic version, and evidence digest to every log record.
- Checkpoint binds the terminal log prefix, record count, sequence index, run, contract, and final closure digest.
- Source attestations bind run and contract identity and are checked against source policy, quantity/unit, method, calibration digest, challenge nonce, and freshness window.
- The evidence-bundle digest is derived from sorted source-attestation digests and bound to the authorization and log.
- Verdict recalculation binds the verified run, contract, evidence digest, and source-attestation digest list to the log, then recomputes first-match verdict and clause from the verified AST.
- Rust's `VerifiedEvidenceBundle` has private fields outside the crate; this is materially stronger than the Python wrapper, though it is not a substitute for process isolation from untrusted code inside the same crate.

## Remediation added after initial review

- Rust SQLite nonce ledger: atomic batch consume, source-scoped unique nonce hashes, durable persistence, rollback and concurrency tests.
- Typed Rust source verifier: consumes an unexpired, source-bound, service-issued challenge batch before returning a verifier-issued evidence capability.
- Rust worker: trust configuration is out-of-band; current time is OS-derived; contract/provenance checks and verdict recalculation occur in Rust.
- Linux IPC: Unix-domain socket, kernel peer-UID allowlist, authenticated challenge issuance, 16-request concurrency cap, 30-second read/write timeouts, and 8 MiB request limit.
- Test coverage includes ledger restart persistence, source scoping, atomic rollback, eight-way concurrent consume, hex-input limits, and kernel peer UID retrieval.

These are implementation mitigations, not deployment sign-off. The Python verifier remains unsafe against hostile same-process code.

## Review limitations

This was a source-level adversarial review of the current branch and visible tests, not an independent third-party penetration test, formal proof, or deployment review. No claim is made about hardware key custody, deployment trust-store integrity, database transaction behavior, operating-system isolation, or real sensor truth. A valid signature authenticates a statement; it does not prove the measurement is physically true.

## Release gate

AT-32 must remain **experimental / not production-certified** until:

1. The Linux socket worker is deployed under a dedicated OS identity with protected executable, trust config, socket parent, and SQLite ledger paths; peer UID policy, service-manager sandboxing, and denial-of-service controls are independently reviewed.
2. Trust pins are provisioned and updated through an authenticated, auditable trust-store mechanism.
3. The Rust nonce ledger is deployed with protected local storage, WAL/SHM permissions, backup/recovery, trusted challenge issuance, clock rollback policy, and crash/retry procedures; Python must not be used as the security authority.
4. Shared Python/Rust boundary vectors cover timestamp and policy-type limits in addition to the existing natural-number parity vectors.
5. The duplicate-policy fix passes CI on the exact reviewed commit.
6. An independent reviewer examines the final protocol, implementation, deployment configuration, and threat model.
