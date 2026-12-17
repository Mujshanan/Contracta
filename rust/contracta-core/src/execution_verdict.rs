//! Independent first-match verdict recalculation for Contracta v2.
use crate::execution_log::{verify_execution_log, ExecutionLogError};
use crate::v2::VerifiedContract;
use crate::execution_sources::VerifiedEvidenceBundle;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecalculatedVerdict { pub step_index: usize, pub verdict: String, pub selected_clause: String }
fn reject<T>(code: &'static str, message: impl Into<String>) -> Result<T, ExecutionLogError> { Err(ExecutionLogError { code, message: message.into() }) }
fn compare(a: u64, op: &str, b: u64) -> Result<bool, ExecutionLogError> {
    match op { "<" => Ok(a < b), "<=" => Ok(a <= b), "==" => Ok(a == b), ">=" => Ok(a >= b), ">" => Ok(a > b), _ => reject("EVAL_CONTRACT", "unsupported comparison operator") }
}
fn parse_nat(v: &Value) -> Result<u64, ExecutionLogError> {
    let s = v.as_str().ok_or_else(|| ExecutionLogError { code: "EVAL_EVIDENCE_ENCODING", message: "nat evidence must be a decimal string".into() })?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) { return reject("EVAL_EVIDENCE_ENCODING", "noncanonical nat evidence"); }
    s.parse().map_err(|_| ExecutionLogError { code: "EVAL_EVIDENCE_RANGE", message: "nat evidence exceeds the supported contract range".into() })
}
fn validated_evidence(ast: &Value, claims: &[Value], digest: &str, run_id: &str, now: i64) -> Result<std::collections::BTreeMap<String, u64>, ExecutionLogError> {
    let decls = ast["evidence"].as_array().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "evidence declarations missing".into() })?;
    let mut specs = std::collections::BTreeMap::new();
    for spec in decls { let id = spec["field_id"].as_str().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid field id".into() })?; if specs.insert(id.to_string(), spec).is_some() { return reject("EVAL_CONTRACT", "duplicate evidence declaration"); } }
    let mut values = std::collections::BTreeMap::new();
    for claim in claims {
        let field = claim["evidence_id"].as_str().ok_or_else(|| ExecutionLogError { code: "EVAL_EVIDENCE_BINDING", message: "evidence_id missing".into() })?;
        let spec = *specs.get(field).ok_or_else(|| ExecutionLogError { code: "EVAL_EVIDENCE_BINDING", message: "undeclared evidence field".into() })?;
        if values.contains_key(field) { return reject("EVAL_EVIDENCE_BINDING", "duplicate claim"); }
        if claim["contract_digest"].as_str() != Some(digest) || claim["run_id"].as_str() != Some(run_id) || claim["source_id"].as_str() != spec["source_id"].as_str() || claim["unit"].as_str() != spec["unit"].as_str() { return reject("EVAL_EVIDENCE_BINDING", "contract/source/unit binding mismatch"); }
        if claim["uncertainty_decimal"].as_str() != Some("0") { return reject("EVAL_EVIDENCE_UNCERTAINTY", "nat/exact requires zero uncertainty"); }
        let value = parse_nat(&claim["value_decimal"])?;
        let low = spec["lower"].as_u64().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid lower bound".into() })?;
        let high = spec["upper"].as_u64().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid upper bound".into() })?;
        if value < low || value > high { return reject("EVAL_EVIDENCE_RANGE", "value outside inclusive contract bounds"); }
        let measured = claim["measured_at_unix"].as_i64().filter(|x| *x >= 0).ok_or_else(|| ExecutionLogError { code: "EVAL_EVIDENCE_FRESHNESS", message: "invalid measurement time".into() })?;
        let age = now.checked_sub(measured).and_then(|x| x.checked_mul(1000)).ok_or_else(|| ExecutionLogError { code: "EVAL_EVIDENCE_FRESHNESS", message: "measurement age overflow".into() })?;
        let freshness = spec["freshness_ms"].as_u64().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid freshness".into() })?;
        if age < 0 || age as u64 > freshness { return reject("EVAL_EVIDENCE_FRESHNESS", "measurement exceeds contract freshness limit"); }
        values.insert(field.to_string(), value);
    }
    Ok(values)
}
fn first_match(ast: &Value, values: &std::collections::BTreeMap<String, u64>) -> Result<(String, String), ExecutionLogError> {
    let rules = ast["rules"].as_array().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "rules missing".into() })?;
    for rule in rules {
        let clause = rule["clause_id"].as_str().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid clause id".into() })?;
        match rule["condition"]["kind"].as_str() {
            Some("default") => return Ok(("ABSTAIN".into(), clause.into())),
            Some("compare") => {
                let field = rule["condition"]["field_id"].as_str().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid condition field".into() })?;
                let actual = match values.get(field) { Some(v) => *v, None => return Ok(("ABSTAIN".into(), clause.into())) };
                let op = rule["condition"]["operator"].as_str().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid operator".into() })?;
                let expected = rule["condition"]["value"].as_u64().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid comparison value".into() })?;
                if compare(actual, op, expected)? { let verdict = rule["verdict"].as_str().ok_or_else(|| ExecutionLogError { code: "EVAL_CONTRACT", message: "invalid verdict".into() })?; return Ok((verdict.into(), clause.into())); }
            },
            _ => return reject("EVAL_CONTRACT", "unsupported condition kind"),
        }
    }
    reject("EVAL_CONTRACT", "no reachable default clause")
}

/// Recompute decisions only from a verifier-issued source evidence capability.
pub fn recalculate_execution_log(raw_log: &[u8], contract: &VerifiedContract, evidence: &VerifiedEvidenceBundle, now_unix: i64, expected_evaluator_semantic_version: &str) -> Result<Vec<RecalculatedVerdict>, ExecutionLogError> {
    let closures = verify_execution_log(raw_log)?;
    let ast = contract.ast().map_err(|e| ExecutionLogError { code: "EVAL_CONTRACT", message: e.to_string() })?;
    if ast["protocol"] != "contracta" || ast["version"] != 2 { return reject("EVAL_CONTRACT", "unsupported AST"); }
    if now_unix < 0 { return reject("EVAL_EVIDENCE_FRESHNESS", "trusted time must be nonnegative"); }
    if expected_evaluator_semantic_version.is_empty() { return reject("EVAL_EVALUATOR_POLICY", "an externally pinned evaluator semantic version is required"); }
    let text = std::str::from_utf8(raw_log).map_err(|_| ExecutionLogError { code: "EVAL_LOG_BINDING", message: "log is not UTF-8".into() })?;
    let rows: Vec<Value> = text[..text.len()-1].split('\n').map(|s| serde_json::from_str(s).expect("log verifier validated JSON")).collect();
    let run_id = rows.first().and_then(|r| r["run_id"].as_str()).ok_or_else(|| ExecutionLogError { code: "EVAL_LOG_BINDING", message: "run identity missing".into() })?;
    if rows.iter().any(|r| r["run_id"].as_str() != Some(run_id)) { return reject("EVAL_LOG_BINDING", "multiple run identities in log"); }
    for row in &rows {
        if row["evaluator_semantic_version"].as_str() != Some(expected_evaluator_semantic_version) { return reject("EVAL_EVALUATOR_POLICY", "execution log evaluator version differs from external verifier policy"); }
        if row["contract_digest"].as_str() != Some(contract.digest.as_str()) { return reject("EVAL_LOG_BINDING", "execution log contains a different contract digest"); }
    }
    if rows.iter().any(|r| r["evidence_digest"] != rows[0]["evidence_digest"] || r["source_attestations"] != rows[0]["source_attestations"]) { return reject("EVAL_LOG_BINDING", "execution records disagree on the run evidence bundle"); }
    if evidence.run_id() != run_id || evidence.contract_digest() != contract.digest { return reject("EVAL_EVIDENCE_BINDING", "verified evidence bundle belongs to another run or contract"); }
    if evidence.evidence_digest() != rows[0]["evidence_digest"].as_str().unwrap_or("") || evidence.source_attestation_digests() != rows[0]["source_attestations"].as_array().map(Vec::as_slice).unwrap_or(&[]) { return reject("EVAL_EVIDENCE_BINDING", "verified evidence bundle does not match execution-log evidence references"); }
    let values = validated_evidence(&ast, evidence.source_claims(), &contract.digest, run_id, now_unix)?;
    let mut results = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let (verdict, clause) = first_match(&ast, &values)?;
        if row["step_index"].as_u64() != Some(index as u64) || row["contract_digest"].as_str() != Some(contract.digest.as_str()) { return reject("EVAL_LOG_BINDING", "record is not bound to verified contract or sequence"); }
        if row["verdict"].as_str() != Some(verdict.as_str()) || row["selected_clause"].as_str() != Some(clause.as_str()) { return reject("VERDICT_MISMATCH", "recorded verdict or clause differs from independent recalculation"); }
        results.push(RecalculatedVerdict { step_index: index, verdict, selected_clause: clause });
    }
    if closures.len() != results.len() { return reject("EVAL_LOG_BINDING", "log record count mismatch"); }
    Ok(results)
}


#[cfg(test)]
mod verified_bundle_binding_tests {
    use super::*;
    use crate::execution_sources::VerifiedEvidenceBundle;
    use sha2::{Digest, Sha256};
    use serde_json::{json, Value};
    use std::fs;

    const LOG_DOMAIN: &[u8] = b"contracta.v2.execution-record.v1:";
    const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn vectors() -> Value {
        serde_json::from_slice(&fs::read("../../fixtures/v2/golden/independent-verdict-vectors.json").unwrap()).unwrap()
    }
    fn contract() -> VerifiedContract {
        let root = "../../fixtures/v2/golden";
        let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
        let manifest = fs::read(format!("{root}/minimal.manifest.json")).unwrap();
        let golden: Value = serde_json::from_slice(&fs::read(format!("{root}/golden-vectors.json")).unwrap()).unwrap();
        crate::v2::verify_signed_contract(&source, &manifest, golden["trust_pin"].as_str().unwrap(), None).unwrap()
    }
    fn bundle(contract: &VerifiedContract, now: i64) -> VerifiedEvidenceBundle {
        let attestation = format!("sha256:{}", "2".repeat(64));
        VerifiedEvidenceBundle { data: json!({
            "run_id":"run_eval_001",
            "contract_digest":contract.digest,
            "evidence_digest":format!("sha256:{}","1".repeat(64)),
            "source_attestation_digests":[attestation],
            "source_claims":[{
                "attestation_digest":attestation,
                "run_id":"run_eval_001",
                "contract_digest":contract.digest,
                "source_id":"solver",
                "evidence_id":"curr_norm",
                "unit":"count",
                "value_decimal":"50",
                "uncertainty_decimal":"0",
                "measured_at_unix":now
            }]
        })}
    }
    fn log(run: &str, contract: &str, evidence: &str, refs: Vec<Value>) -> Vec<u8> {
        let mut row = json!({
            "protocol_version":"contracta.v2.execution-log.v1",
            "evaluator_semantic_version":"contracta.v2.evaluator.v1",
            "contract_digest":contract,
            "run_id":run,
            "evidence_digest":evidence,
            "source_attestations":refs,
            "selected_clause":"pass_small",
            "verdict":"PASS",
            "assurance_grade":"SOURCE_ATTESTED",
            "step_index":0,
            "previous_closure_digest":GENESIS
        });
        let mut payload = LOG_DOMAIN.to_vec();
        payload.extend_from_slice(&serde_json::to_vec(&row).unwrap());
        row["closure_digest"] = Value::String(format!("sha256:{:x}", Sha256::digest(payload)));
        let mut bytes = serde_json::to_vec(&row).unwrap();
        bytes.push(b'\n');
        bytes
    }

    #[test]
    fn rust_consumes_each_shared_verified_bundle_binding_vector_independently() {
        let c = contract();
        let f = vectors();
        let now = f["now_unix"].as_i64().unwrap();
        for vector in f["verified_bundle_negative_vectors"].as_array().unwrap() {
            let mut e = bundle(&c, now);
            let mut run = "run_eval_001".to_string();
            let mut digest = e.evidence_digest().to_string();
            let mut refs = e.source_attestation_digests().to_vec();
            match vector["operation"].as_str().unwrap() {
                "run_mismatch" => run = "other_run".into(),
                "contract_mismatch" => e.data["contract_digest"] = Value::String(format!("sha256:{}","3".repeat(64))),
                "digest_mismatch" => digest = format!("sha256:{}","4".repeat(64)),
                "attestation_set_mismatch" => refs.clear(),
                operation => panic!("unknown vector operation: {operation}")
            }
            let err = recalculate_execution_log(
                &log(&run, &c.digest, &digest, refs), &c, &e, now, "contracta.v2.evaluator.v1"
            ).unwrap_err();
            assert_eq!(err.code, vector["expected_code"].as_str().unwrap(), "{}", vector["id"]);
        }
    }

    #[test]
    fn first_match_rule_order_is_preserved() {
        let ast = json!({"rules":[
            {"clause_id":"first","verdict":"PASS","condition":{"kind":"compare","field_id":"x","operator":"<=","value":50}},
            {"clause_id":"default","verdict":"ABSTAIN","condition":{"kind":"default"}}
        ]});
        let mut values = std::collections::BTreeMap::new();
        values.insert("x".to_string(), 50);
        assert_eq!(first_match(&ast, &values).unwrap(), ("PASS".into(), "first".into()));
        values.insert("x".to_string(), 51);
        assert_eq!(first_match(&ast, &values).unwrap(), ("ABSTAIN".into(), "default".into()));
        values.clear();
        assert_eq!(first_match(&ast, &values).unwrap(), ("ABSTAIN".into(), "first".into()));
    }
    #[test]
    fn oversized_nat_uses_shared_range_error_category() {
        let c = contract();
        let f = vectors();
        let now = f["now_unix"].as_i64().unwrap();
        for vector in f["numeric_parity_vectors"].as_array().unwrap() {
            let mut e = bundle(&c, now);
            e.data["source_claims"][0]["value_decimal"] = vector["value_decimal"].clone();
            let err = recalculate_execution_log(
                &log(e.run_id(), &c.digest, e.evidence_digest(), e.source_attestation_digests().to_vec()),
                &c, &e, now, "contracta.v2.evaluator.v1"
            ).unwrap_err();
            assert_eq!(err.code, vector["expected_code"].as_str().unwrap(), "{}", vector["id"]);
        }
    }

}
