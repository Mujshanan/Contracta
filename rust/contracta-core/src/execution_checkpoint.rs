//! Signed terminal checkpoints for Contracta v2 execution logs.
use crate::execution_log::{verify_execution_log, ExecutionLogError};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const DOMAIN: &[u8] = b"contracta.v2.execution-checkpoint.v1:";
const PROFILE: &str = "contracta.v2.execution-checkpoint.v1";

fn reject<T>(code: &'static str, message: impl Into<String>) -> Result<T, ExecutionLogError> {
    Err(ExecutionLogError { code, message: message.into() })
}
fn digest_ok(s: &str) -> bool {
    s.strip_prefix("sha256:").map(|v| v.len() == 64 &&
        v.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).unwrap_or(false)
}
fn hex_ok(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn canonical(v: &Value) -> Result<Vec<u8>, ExecutionLogError> {
    serde_json::to_vec(v).map_err(|e| ExecutionLogError {
        code: "CHECKPOINT_CANONICALIZATION", message: e.to_string()
    })
}

/// Authenticate the exact execution-log prefix boundary using an independently supplied key fingerprint.
pub fn verify_execution_checkpoint(
    raw_log: &[u8], checkpoint_raw: &[u8], trusted_fingerprint: &str,
) -> Result<Value, ExecutionLogError> {
    let closures = verify_execution_log(raw_log)?;
    let text = std::str::from_utf8(checkpoint_raw).map_err(|_| ExecutionLogError {
        code: "CHECKPOINT_ENCODING", message: "checkpoint must be ASCII".into()
    })?;
    if !text.is_ascii() { return reject("CHECKPOINT_ENCODING", "checkpoint must be ASCII"); }
    let value: Value = serde_json::from_str(text).map_err(|e| ExecutionLogError {
        code: "CHECKPOINT_CANONICALIZATION", message: e.to_string()
    })?;
    if canonical(&value)? != checkpoint_raw {
        return reject("CHECKPOINT_CANONICALIZATION", "checkpoint JSON is not canonical");
    }
    let obj = value.as_object().ok_or_else(|| ExecutionLogError {
        code: "CHECKPOINT_SCHEMA", message: "checkpoint must be an object".into()
    })?;
    let expected: BTreeSet<&str> = [
        "protocol_version", "run_id", "contract_digest", "record_count",
        "final_step_index", "final_closure_digest", "signer_fingerprint",
        "public_key", "signature",
    ].into_iter().collect();
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    if keys != expected { return reject("CHECKPOINT_SCHEMA", "checkpoint must contain exactly the specified fields"); }
    let get_str = |k: &str| -> Result<&str, ExecutionLogError> {
        obj.get(k).and_then(Value::as_str).ok_or_else(|| ExecutionLogError {
            code: "CHECKPOINT_SCHEMA", message: format!("{k} must be a string")
        })
    };
    if get_str("protocol_version")? != PROFILE { return reject("CHECKPOINT_SCHEMA", "unsupported checkpoint profile"); }
    if get_str("run_id")?.is_empty() { return reject("CHECKPOINT_SCHEMA", "run_id must be nonempty"); }
    for k in ["contract_digest", "final_closure_digest", "signer_fingerprint"] {
        if !digest_ok(get_str(k)?) { return reject("CHECKPOINT_SCHEMA", format!("{k} must be a SHA-256 digest")); }
    }
    let count = obj.get("record_count").and_then(Value::as_u64).ok_or_else(|| ExecutionLogError {
        code: "CHECKPOINT_SCHEMA", message: "record_count must be a nonnegative integer".into()
    })?;
    let final_index = obj.get("final_step_index").and_then(Value::as_u64).ok_or_else(|| ExecutionLogError {
        code: "CHECKPOINT_SCHEMA", message: "final_step_index must be a nonnegative integer".into()
    })?;
    if count == 0 || final_index != count - 1 { return reject("CHECKPOINT_SCHEMA", "record count and final sequence index are inconsistent"); }
    let key_hex = get_str("public_key")?;
    let sig_hex = get_str("signature")?;
    if !hex_ok(key_hex, 64) { return reject("CHECKPOINT_SCHEMA", "public_key must be 32-byte lowercase hex"); }
    if !hex_ok(sig_hex, 128) { return reject("CHECKPOINT_SCHEMA", "signature must be 64-byte lowercase hex"); }

    let lines = std::str::from_utf8(raw_log).expect("execution log verifier checked ASCII");
    let records: Vec<Value> = lines[..lines.len()-1].split('\n')
        .map(|line| serde_json::from_str(line).expect("execution log verifier parsed each record"))
        .collect();
    let last = records.last().ok_or_else(|| ExecutionLogError {
        code: "CHECKPOINT_MISMATCH", message: "execution log is empty".into()
    })?;
    if count != records.len() as u64 { return reject("CHECKPOINT_MISMATCH", "checkpoint record count does not match log"); }
    if final_index != last["step_index"].as_u64().unwrap_or(u64::MAX) { return reject("CHECKPOINT_MISMATCH", "checkpoint final sequence index does not match log"); }
    if get_str("final_closure_digest")? != closures.last().map(String::as_str).unwrap_or("") {
        return reject("CHECKPOINT_MISMATCH", "checkpoint final closure does not match log");
    }
    for row in &records {
        if row["run_id"].as_str() != Some(get_str("run_id")?)
            || row["contract_digest"].as_str() != Some(get_str("contract_digest")?) {
            return reject("CHECKPOINT_MISMATCH", "checkpoint run or contract identity does not match every record");
        }
    }

    if !digest_ok(trusted_fingerprint) { return reject("CHECKPOINT_TRUST", "external trust pin must be a SHA-256 fingerprint"); }
    let decode = |s: &str| -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).expect("validated lowercase hex")).collect()
    };
    let key_bytes = decode(key_hex);
    let key_array: [u8; 32] = key_bytes.as_slice().try_into().expect("validated 32-byte key");
    let actual_fingerprint = format!("sha256:{:x}", Sha256::digest(key_bytes));
    if get_str("signer_fingerprint")? != actual_fingerprint { return reject("CHECKPOINT_KEY", "embedded signer fingerprint does not match public key"); }
    if trusted_fingerprint != actual_fingerprint { return reject("CHECKPOINT_TRUST", "signer does not match independently supplied trust pin"); }
    let verifying_key = VerifyingKey::from_bytes(&key_array).map_err(|_| ExecutionLogError {
        code: "CHECKPOINT_KEY", message: "invalid Ed25519 public key".into()
    })?;
    let signature_bytes = decode(sig_hex);
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| ExecutionLogError {
        code: "CHECKPOINT_SCHEMA", message: "invalid Ed25519 signature encoding".into()
    })?;
    let mut payload: Map<String, Value> = obj.clone();
    payload.remove("signature");
    verifying_key.verify(&[DOMAIN, &canonical(&Value::Object(payload))?].concat(), &signature)
        .map_err(|_| ExecutionLogError { code: "CHECKPOINT_SIGNATURE", message: "terminal checkpoint signature is invalid".into() })?;

    Ok(serde_json::json!({
        "run_id": get_str("run_id")?,
        "contract_digest": get_str("contract_digest")?,
        "record_count": count,
        "final_step_index": final_index,
        "final_closure_digest": get_str("final_closure_digest")?,
        "signer_fingerprint": actual_fingerprint
    }))
}
