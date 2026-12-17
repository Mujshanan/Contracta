//! Single-request worker for a trusted supervisor.
//! Run this binary under a dedicated OS identity. The supervisor must fix the
//! trust-config path and ledger path; never let an untrusted client choose either.
use contracta_core::execution_sources::verify_execution_provenance_with_sources_typed_and_ledger;
use contracta_core::execution_verdict::recalculate_execution_log;
use contracta_core::nonce_ledger::NonceLedger;
use contracta_core::v2::verify_signed_contract;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourcePolicy {
    source_id: String,
    fingerprint: String,
    quantities: BTreeMap<String, Vec<String>>,
    allowed_methods: Vec<String>,
    allowed_calibration_digests: Vec<String>,
    expected_nonce: String,
    max_age_seconds: i64,
    future_skew_seconds: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustConfig {
    contract_signer_fingerprint: String,
    authorizer_fingerprint: String,
    checkpoint_fingerprint: String,
    allowed_evaluator_versions: Vec<String>,
    evaluator_semantic_version: String,
    source_policies: Vec<SourcePolicy>,
    nonce_ledger_path: PathBuf,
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

fn run(request: Request, config: TrustConfig) -> Result<Value, (String, String)> {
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
    let policies = serde_json::to_value(&config.source_policies)
        .map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
    let ledger = NonceLedger::open(&config.nonce_ledger_path)
        .map_err(|e| (e.code.into(), e.message))?;
    let now = now_unix().map_err(|e| ("TRUSTED_TIME".into(), e))?;

    // This is the capability-issuing boundary. The ledger commits every nonce
    // atomically before a verified bundle is returned to the recalculator.
    let evidence = verify_execution_provenance_with_sources_typed_and_ledger(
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

fn main() {
    let result = (|| -> Result<Value, (String, String)> {
        let mut args = std::env::args_os().skip(1);
        let flag = args.next().ok_or_else(|| ("CONFIG".into(), "expected --trust-config PATH".into()))?;
        let path = args.next().ok_or_else(|| ("CONFIG".into(), "missing trust config path".into()))?;
        if flag != "--trust-config" || args.next().is_some() {
            return Err(("CONFIG".into(), "only --trust-config PATH is accepted".into()));
        }
        let config_path = PathBuf::from(path);
        let metadata = std::fs::symlink_metadata(&config_path)
            .map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES {
            return Err(("TRUST_CONFIG".into(), "trust config must be a bounded regular non-symlink file".into()));
        }
        let config_bytes = std::fs::read(&config_path).map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
        let config: TrustConfig = serde_json::from_slice(&config_bytes)
            .map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
        let canonical_config = serde_json::to_vec(&config)
            .map_err(|e| ("TRUST_CONFIG".into(), e.to_string()))?;
        if canonical_config != config_bytes {
            return Err(("TRUST_CONFIG".into(), "trust config must be canonical JSON (also rejects duplicate map keys)".into()));
        }
        if config.nonce_ledger_path.as_os_str().is_empty() || !config.nonce_ledger_path.is_absolute() {
            return Err(("TRUST_CONFIG".into(), "nonce ledger path must be absolute".into()));
        }

        let mut input = Vec::new();
        io::stdin().take((MAX_REQUEST_BYTES + 1) as u64).read_to_end(&mut input)
            .map_err(|e| ("REQUEST_IO".into(), e.to_string()))?;
        if input.len() > MAX_REQUEST_BYTES {
            return Err(("REQUEST_LIMIT".into(), "request exceeds 8 MiB".into()));
        }
        let request: Request = serde_json::from_slice(&input)
            .map_err(|e| ("REQUEST_SCHEMA".into(), e.to_string()))?;
        run(request, config)
    })();

    let output = match result {
        Ok(value) => value,
        Err((code, message)) => json!({"ok": false, "code": code, "message": message}),
    };
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    let _ = serde_json::to_writer(&mut stdout, &output);
    let _ = stdout.write_all(b"\n");
    let _ = stdout.flush();
}
