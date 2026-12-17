//! Rust verifier worker and Linux Unix-domain-socket service.
//! Deploy under a dedicated OS identity; the supervisor fixes the trust config.
use contracta_core::execution_sources::verify_execution_provenance_with_sources_typed_and_issued_challenges;
use contracta_core::execution_verdict::recalculate_execution_log;
use contracta_core::nonce_ledger::NonceLedger;
use contracta_core::v2::verify_signed_contract;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    contract_source_hex: String,
    manifest_hex: String,
    execution_log_hex: String,
    authorization_hex: String,
    checkpoint_hex: String,
    source_attestations_hex: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeRequest {
    operation: String,
    source_id: String,
    #[serde(default = "default_challenge_ttl")]
    ttl_seconds: i64,
}

fn default_challenge_ttl() -> i64 { 300 }

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct SourcePolicy {
    source_id: String,
    fingerprint: String,
    quantities: BTreeMap<String, Vec<String>>,
    allowed_methods: Vec<String>,
    allowed_calibration_digests: Vec<String>,
    #[serde(default)]
    expected_nonce: String,
    max_age_seconds: i64,
    future_skew_seconds: i64,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct TrustConfig {
    contract_signer_fingerprint: String,
    authorizer_fingerprint: String,
    checkpoint_fingerprint: String,
    allowed_evaluator_versions: Vec<String>,
    evaluator_semantic_version: String,
    source_policies: Vec<SourcePolicy>,
    nonce_ledger_path: PathBuf,
    allowed_client_uids: Vec<u32>,
}

fn decode_hex(s: &str, label: &str, limit: usize) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || s.len() / 2 > limit
        || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("{label} must be bounded lowercase even-length hex"));
    }
    (0..s.len()).step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("invalid {label} hex")))
        .collect()
}

fn now_unix() -> Result<i64, String> {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    i64::try_from(n).map_err(|e| e.to_string())
}

fn run(request: Request, config: &TrustConfig) -> Result<Value, (String, String)> {
    if config.evaluator_semantic_version.is_empty()
        || !config.allowed_evaluator_versions.iter().any(|v| v == &config.evaluator_semantic_version) {
        return Err(("EVAL_EVALUATOR_POLICY".into(), "configured evaluator semantic version is not allowlisted".into()));
    }
    let source = decode_hex(&request.contract_source_hex, "contract_source", 1024 * 1024)
        .map_err(|e| ("REQUEST_ENCODING".into(), e))?;
    let manifest = decode_hex(&request.manifest_hex, "manifest", 1024 * 1024)
        .map_err(|e| ("REQUEST_ENCODING".into(), e))?;
    let log = decode_hex(&request.execution_log_hex, "execution_log", 4 * 1024 * 1024)
        .map_err(|e| ("REQUEST_ENCODING".into(), e))?;
    let authorization = decode_hex(&request.authorization_hex, "authorization", 1024 * 1024)
        .map_err(|e| ("REQUEST_ENCODING".into(), e))?;
    let checkpoint = decode_hex(&request.checkpoint_hex, "checkpoint", 1024 * 1024)
        .map_err(|e| ("REQUEST_ENCODING".into(), e))?;
    let attestations: Result<Vec<Vec<u8>>, String> = request.source_attestations_hex.iter()
        .map(|s| decode_hex(s, "source_attestation", 1024 * 1024)).collect();
    let attestations = attestations.map_err(|e| ("REQUEST_ENCODING".into(), e))?;

    let contract = verify_signed_contract(&source, &manifest, &config.contract_signer_fingerprint, None)
        .map_err(|e| ("CONTRACT_VERIFICATION".into(), e.to_string()))?;
    let mut policies = serde_json::to_value(&config.source_policies)
        .map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
    let ledger = NonceLedger::open(&config.nonce_ledger_path)
        .map_err(|e| (e.code.into(), e.message))?;
    let now = now_unix().map_err(|e| ("TRUSTED_TIME".into(), e))?;

    // The nonce is untrusted until signature verification completes. It is copied
    // into the policy only so the verifier can compare it; the ledger independently
    // requires a matching unexpired challenge issued by this worker.
    let policy_array = policies.as_array_mut().ok_or_else(|| ("TRUST_CONFIG".into(), "source policies must be an array".into()))?;
    for raw_attestation in &attestations {
        let value: Value = serde_json::from_slice(raw_attestation)
            .map_err(|e| ("SOURCE_SCHEMA".into(), e.to_string()))?;
        let source_id = value.get("source_id").and_then(Value::as_str)
            .ok_or_else(|| ("SOURCE_SCHEMA".into(), "attestation source_id is missing".into()))?;
        let nonce = value.get("nonce").and_then(Value::as_str)
            .ok_or_else(|| ("SOURCE_SCHEMA".into(), "attestation nonce is missing".into()))?;
        let policy = policy_array.iter_mut().find(|p| p["source_id"].as_str() == Some(source_id))
            .ok_or_else(|| ("SOURCE_POLICY".into(), "source is not present in trusted policy".into()))?;
        policy["expected_nonce"] = Value::String(nonce.to_string());
    }

    let evidence = verify_execution_provenance_with_sources_typed_and_issued_challenges(
        &log, &authorization, &checkpoint, &attestations,
        &config.authorizer_fingerprint, &config.checkpoint_fingerprint,
        &config.allowed_evaluator_versions.iter().map(String::as_str).collect::<Vec<_>>(),
        &policies, now, &ledger,
    ).map_err(|e| (e.code.into(), e.message))?;

    let verdicts = recalculate_execution_log(
        &log, &contract, &evidence, now, &config.evaluator_semantic_version,
    ).map_err(|e| (e.code.into(), e.message))?;

    Ok(json!({
        "ok": true,
        "contract_digest": contract.digest,
        "run_id": evidence.run_id(),
        "evidence_digest": evidence.evidence_digest(),
        "source_count": evidence.source_claims().len(),
        "verdicts": verdicts.iter().map(|v| json!({
            "step_index": v.step_index,
            "verdict": v.verdict,
            "selected_clause": v.selected_clause
        })).collect::<Vec<_>>()
    }))
}

fn response(input: &[u8], config: &TrustConfig, allow_challenge_issuance: bool) -> Value {
    if input.len() > MAX_REQUEST_BYTES {
        return json!({"ok": false, "code": "REQUEST_LIMIT", "message": "request exceeds 8 MiB"});
    }
    let value: Value = match serde_json::from_slice(input) {
        Ok(value) => value,
        Err(e) => return json!({"ok": false, "code": "REQUEST_SCHEMA", "message": e.to_string()}),
    };
    if value.get("operation").and_then(Value::as_str) == Some("issue_challenge") {
        if !allow_challenge_issuance {
            return json!({"ok": false, "code": "IPC_REQUIRED", "message": "challenge issuance is available only through the authenticated service socket"});
        }
        let challenge: ChallengeRequest = match serde_json::from_value(value) {
            Ok(request) => request,
            Err(e) => return json!({"ok": false, "code": "REQUEST_SCHEMA", "message": e.to_string()}),
        };
        if challenge.operation != "issue_challenge" ||
            !config.source_policies.iter().any(|p| p.source_id == challenge.source_id) {
            return json!({"ok": false, "code": "SOURCE_POLICY", "message": "challenge source is not configured"});
        }
        let now = match now_unix() {
            Ok(now) => now,
            Err(e) => return json!({"ok": false, "code": "TRUSTED_TIME", "message": e}),
        };
        let ledger = match NonceLedger::open(&config.nonce_ledger_path) {
            Ok(ledger) => ledger,
            Err(e) => return json!({"ok": false, "code": e.code, "message": e.message}),
        };
        return match ledger.issue_challenge(&challenge.source_id, now, challenge.ttl_seconds) {
            Ok(nonce) => json!({"ok": true, "operation": "challenge_issued", "source_id": challenge.source_id,
                "nonce": nonce, "issued_at_unix": now, "expires_at_unix": now + challenge.ttl_seconds}),
            Err(e) => json!({"ok": false, "code": e.code, "message": e.message}),
        };
    }
    match serde_json::from_value::<Request>(value) {
        Ok(request) => match run(request, config) {
            Ok(value) => value,
            Err((code, message)) => json!({"ok": false, "code": code, "message": message}),
        },
        Err(e) => json!({"ok": false, "code": "REQUEST_SCHEMA", "message": e.to_string()}),
    }
}

fn load_config(path: &std::path::Path) -> Result<TrustConfig, (String, String)> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES {
        return Err(("TRUST_CONFIG".into(), "trust config must be a bounded regular non-symlink file".into()));
    }
    let bytes = std::fs::read(path).map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
    let config: TrustConfig = serde_json::from_slice(&bytes)
        .map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
    if serde_json::to_vec(&config).map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))? != bytes {
        return Err(("TRUST_CONFIG".into(), "trust config must be canonical JSON (also rejects duplicate map keys)".into()));
    }
    if config.nonce_ledger_path.as_os_str().is_empty() || !config.nonce_ledger_path.is_absolute() {
        return Err(("TRUST_CONFIG".into(), "nonce ledger path must be absolute".into()));
    }
    if config.contract_signer_fingerprint.is_empty()
        || config.authorizer_fingerprint.is_empty()
        || config.checkpoint_fingerprint.is_empty()
        || config.evaluator_semantic_version.is_empty()
        || config.allowed_evaluator_versions.is_empty() {
        return Err(("TRUST_CONFIG".into(), "trust pins and evaluator allowlist must be nonempty".into()));
    }
    let mut source_ids = std::collections::BTreeSet::new();
    for policy in &config.source_policies {
        if policy.source_id.trim().is_empty()
            || !source_ids.insert(policy.source_id.as_str())
            || policy.fingerprint.is_empty()
            || policy.quantities.is_empty()
            || policy.allowed_methods.is_empty()
            || policy.allowed_calibration_digests.is_empty()
            || policy.max_age_seconds < 0
            || policy.future_skew_seconds < 0 {
            return Err(("TRUST_CONFIG".into(), "source policy is incomplete, invalid, or has duplicate source_id".into()));
        }
    }
    if config.source_policies.is_empty() {
        return Err(("TRUST_CONFIG".into(), "at least one source policy is required".into()));
    }
    Ok(config)
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32, String> {
    use std::os::fd::AsRawFd;
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut length,
        )
    };
    if rc != 0 { return Err(io::Error::last_os_error().to_string()); }
    Ok(credentials.uid)
}

#[cfg(target_os = "linux")]
fn authorize_peer(
    stream: &std::os::unix::net::UnixStream,
    allowed_uids: &[u32],
) -> Result<u32, (String, String)> {
    let uid = peer_uid(stream).map_err(|e| ("IPC_PEER_IDENTITY".into(), e))?;
    if !allowed_uids.contains(&uid) {
        return Err(("IPC_PEER_DENIED".into(), "peer UID is not authorized".into()));
    }
    Ok(uid)
}

#[cfg(target_os = "linux")]
fn handle_authorized_stream(
    mut stream: std::os::unix::net::UnixStream,
    config: TrustConfig,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut input = Vec::new();
    let read_result = (&mut stream).take((MAX_REQUEST_BYTES + 1) as u64).read_to_end(&mut input);
    let output = match read_result {
        Ok(_) => response(&input, &config, true),
        Err(e) => json!({"ok":false,"code":"REQUEST_IO","message":e.to_string()}),
    };
    let _ = serde_json::to_writer(&mut stream, &output);
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
}

#[cfg(target_os = "linux")]
fn serve(config: TrustConfig, socket_path: PathBuf) -> Result<(), (String, String)> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::thread;

    if !socket_path.is_absolute() {
        return Err(("SOCKET_CONFIG".into(), "socket path must be absolute".into()));
    }
    if config.allowed_client_uids.is_empty() {
        return Err(("SOCKET_CONFIG".into(), "at least one allowed client UID must be configured".into()));
    }
    if std::fs::symlink_metadata(&socket_path).is_ok() {
        return Err(("SOCKET_CONFIG".into(), "refusing to replace an existing socket/path".into()));
    }
    let listener = UnixListener::bind(&socket_path).map_err(|e| ("SOCKET_BIND".into(), e.to_string()))?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| ("SOCKET_PERMISSIONS".into(), e.to_string()))?;

    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _peer_uid = match authorize_peer(&stream, &config.allowed_client_uids) {
            Ok(uid) => uid,
            Err((code, message)) => {
                let _ = serde_json::to_writer(&mut stream, &json!({"ok":false,"code":code,"message":message}));
                let _ = stream.write_all(b"\n");
                continue;
            }
        };
        let previous = active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if previous >= 16 {
            active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            let _ = serde_json::to_writer(&mut stream, &json!({"ok":false,"code":"IPC_BUSY","message":"maximum concurrent verifier requests reached"}));
            let _ = stream.write_all(b"\n");
            continue;
        }
        let config = config.clone();
        let active_for_thread = active.clone();
        thread::spawn(move || {
            struct ActiveGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for ActiveGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                }
            }
            let _guard = ActiveGuard(active_for_thread);
            handle_authorized_stream(stream, config);
        });;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn serve(_config: TrustConfig, _socket_path: PathBuf) -> Result<(), (String, String)> {
    Err(("IPC_UNSUPPORTED".into(), "peer-credential Unix socket service currently requires Linux".into()))
}

// The trust-config path is an administrator-controlled launch argument, never request data.
fn main() {
    let result = (|| -> Result<(), (String, String)> {
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        let serve_mode = args.first().map(|x| x == "--serve").unwrap_or(false);
        let config_path;
        let socket_path;
        if serve_mode {
            if args.len() != 5 || args[1] != "--trust-config" || args[3] != "--socket" {
                return Err((
                    "CONFIG".into(),
                    "usage: contracta-verifier --serve --trust-config PATH --socket ABSOLUTE_PATH".into(),
                ));
            }
            config_path = PathBuf::from(&args[2]);
            socket_path = Some(PathBuf::from(&args[4]));
        } else {
            if args.len() != 2 || args[0] != "--trust-config" {
                return Err((
                    "CONFIG".into(),
                    "usage: contracta-verifier --trust-config PATH".into(),
                ));
            }
            config_path = PathBuf::from(&args[1]);
            socket_path = None;
        }
        let config = load_config(&config_path)?;
        if serve_mode {
            serve(config, socket_path.unwrap())
        } else {
            let mut input = Vec::new();
            io::stdin().take((MAX_REQUEST_BYTES + 1) as u64).read_to_end(&mut input)
                .map_err(|e| ("REQUEST_IO".into(), e.to_string()))?;
            let output = response(&input, &config, false);
            let mut stdout = io::BufWriter::new(io::stdout().lock());
            serde_json::to_writer(&mut stdout, &output).map_err(|e| ("RESPONSE".into(), e.to_string()))?;
            stdout.write_all(b"\n").map_err(|e| ("RESPONSE".into(), e.to_string()))?;
            stdout.flush().map_err(|e| ("RESPONSE".into(), e.to_string()))?;
            Ok(())
        }
    })();

    if let Err((code, message)) = result {
        let mut stdout = io::BufWriter::new(io::stdout().lock());
        let _ = serde_json::to_writer(&mut stdout, &json!({"ok":false,"code":code,"message":message}));
        let _ = stdout.write_all(b"\n");
        let _ = stdout.flush();
        std::process::exit(2);
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decoder_rejects_uppercase_odd_and_oversized_payloads() {
        assert_eq!(decode_hex("00ff", "test", 2).unwrap(), vec![0, 255]);
        assert!(decode_hex("0F", "test", 2).is_err());
        assert!(decode_hex("0", "test", 2).is_err());
        assert!(decode_hex("0000", "test", 1).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_peer_credentials_match_kernel_reported_uid() {
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("contracta-peer-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert_eq!(peer_uid(&server).unwrap(), unsafe { libc::getuid() });
        drop(client); drop(server); drop(listener);
        let _ = std::fs::remove_file(path);
    }
    #[test]
    fn challenge_issuance_requires_service_mode_and_returns_one_time_token() {
        let ledger_path = std::env::temp_dir().join(format!("contracta-worker-challenge-{}.sqlite", std::process::id()));
        let mut quantities = BTreeMap::new();
        quantities.insert("displacement".to_string(), vec!["mm".to_string()]);
        let policy = SourcePolicy {
            source_id: "sensor-A".into(),
            fingerprint: "sha256:test".into(),
            quantities,
            allowed_methods: vec!["method-v1".into()],
            allowed_calibration_digests: vec!["sha256:calibration".into()],
            expected_nonce: String::new(),
            max_age_seconds: 300,
            future_skew_seconds: 5,
        };
        let config = TrustConfig {
            contract_signer_fingerprint: "sha256:contract".into(),
            authorizer_fingerprint: "sha256:authorizer".into(),
            checkpoint_fingerprint: "sha256:checkpoint".into(),
            allowed_evaluator_versions: vec!["contracta.v2.evaluator.v1".into()],
            evaluator_semantic_version: "contracta.v2.evaluator.v1".into(),
            source_policies: vec![policy],
            nonce_ledger_path: ledger_path.clone(),
            allowed_client_uids: vec![unsafe { libc::getuid() }],
        };
        let request = br#"{"operation":"issue_challenge","source_id":"sensor-A","ttl_seconds":120}"#;
        assert_eq!(response(request, &config, false)["code"], "IPC_REQUIRED");
        let issued = response(request, &config, true);
        assert_eq!(issued["ok"], true);
        let nonce = issued["nonce"].as_str().unwrap();
        assert_eq!(nonce.len(), 64);
        assert_eq!(issued["expires_at_unix"].as_i64().unwrap() - issued["issued_at_unix"].as_i64().unwrap(), 120);
        let _ = std::fs::remove_file(ledger_path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_socket_round_trip_authenticates_peer_and_issues_challenge() {
        use std::net::Shutdown;
        use std::os::unix::net::{UnixListener, UnixStream};
        let socket = std::env::temp_dir().join(format!("contracta-ipc-roundtrip-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let mut quantities = BTreeMap::new();
        quantities.insert("displacement".to_string(), vec!["mm".to_string()]);
        let config = TrustConfig {
            contract_signer_fingerprint: "sha256:contract".into(),
            authorizer_fingerprint: "sha256:authorizer".into(),
            checkpoint_fingerprint: "sha256:checkpoint".into(),
            allowed_evaluator_versions: vec!["contracta.v2.evaluator.v1".into()],
            evaluator_semantic_version: "contracta.v2.evaluator.v1".into(),
            source_policies: vec![SourcePolicy {
                source_id: "sensor-A".into(),
                fingerprint: "sha256:source".into(),
                quantities,
                allowed_methods: vec!["method-v1".into()],
                allowed_calibration_digests: vec!["sha256:calibration".into()],
                expected_nonce: String::new(),
                max_age_seconds: 300,
                future_skew_seconds: 5,
            }],
            nonce_ledger_path: std::env::temp_dir().join(format!("contracta-ipc-ledger-{}.sqlite", std::process::id())),
            allowed_client_uids: vec![unsafe { libc::getuid() }],
        };
        let server_config = config.clone();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            authorize_peer(&stream, &server_config.allowed_client_uids).unwrap();
            handle_authorized_stream(stream, server_config);
        });
        let mut client = UnixStream::connect(&socket).unwrap();
        client.write_all(br#"{"operation":"issue_challenge","source_id":"sensor-A"}"#).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut output = String::new();
        client.read_to_string(&mut output).unwrap();
        server.join().unwrap();
        let result: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(result["ok"], true);
        assert_eq!(result["nonce"].as_str().unwrap().len(), 64);
        let _ = std::fs::remove_file(socket);
        let _ = std::fs::remove_file(config.nonce_ledger_path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_socket_peer_uid_allowlist_rejects_unlisted_client() {
        use std::os::unix::net::{UnixListener, UnixStream};
        let socket = std::env::temp_dir().join(format!("contracta-ipc-deny-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            authorize_peer(&stream, &[u32::MAX]).unwrap_err().0
        });
        let client = UnixStream::connect(&socket).unwrap();
        assert_eq!(server.join().unwrap(), "IPC_PEER_DENIED");
        drop(client);
        let _ = std::fs::remove_file(socket);
    }

}
