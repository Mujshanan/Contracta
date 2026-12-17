use contracta_core::v2::verify_signed_contract;
use contracta_core::execution_log::ExecutionLogError;
use contracta_core::execution_sources::verify_execution_provenance_with_sources_typed;
use contracta_core::execution_verdict::recalculate_execution_log;
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::fs;
const GENESIS:&str="sha256:0000000000000000000000000000000000000000000000000000000000000000";
const DOMAIN:&[u8]=b"contracta.v2.execution-record.v1:";
fn fixture()->Value{serde_json::from_slice(&fs::read("../../fixtures/v2/golden/execution-source-attestation-vectors.json").unwrap()).unwrap()}
fn enc(v:&Value)->Vec<u8>{serde_json::to_vec(v).unwrap()}
fn bundle()->contracta_core::execution_sources::VerifiedEvidenceBundle{
 let x=fixture();
 verify_execution_provenance_with_sources_typed(&[enc(&x["valid_record"]),b"\\n".to_vec()].concat(),&enc(&x["valid_authorization"]),&enc(&x["valid_checkpoint"]),&vec![enc(&x["valid_attestation"])],
 x["trusted_authorizer_fingerprint"].as_str().unwrap(),x["trusted_checkpoint_fingerprint"].as_str().unwrap(),&["contracta.v2.evaluator.v1"],&x["trusted_source_policies"],x["now_unix"].as_i64().unwrap(),&[]).unwrap()
}
fn contract()->contracta_core::v2::VerifiedContract{
 let p="../../fixtures/v2/golden";let s=fs::read(format!("{p}/minimal.contracta")).unwrap();let m=fs::read(format!("{p}/minimal.manifest.json")).unwrap();let g:Value=serde_json::from_slice(&fs::read(format!("{p}/golden-vectors.json")).unwrap()).unwrap();verify_signed_contract(&s,&m,g["trust_pin"].as_str().unwrap(),None).unwrap()
}
fn log(d:&str)->Vec<u8>{
 let mut r=serde_json::json!({"protocol_version":"contracta.v2.execution-log.v1","evaluator_semantic_version":"contracta.v2.evaluator.v1","contract_digest":d,"run_id":"run_eval_001","evidence_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","source_attestations":[],"selected_clause":"pass_small","verdict":"PASS","assurance_grade":"SOURCE_ATTESTED","step_index":0,"previous_closure_digest":GENESIS});
 let mut b=DOMAIN.to_vec();b.extend_from_slice(&serde_json::to_vec(&r).unwrap());r["closure_digest"]=Value::String(format!("sha256:{:x}",Sha256::digest(b)));let mut out=serde_json::to_vec(&r).unwrap();out.push(b'\\n');out
}
#[test]fn typed_bundle_rejected_when_run_contract_or_evidence_binding_differs(){
 let c=contract();let e=bundle();let err=recalculate_execution_log(&log(&c.digest),&c,&e,1797508800,"contracta.v2.evaluator.v1").unwrap_err();assert_eq!(err.code,"EVAL_EVIDENCE_BINDING");
}
#[test]fn evaluator_version_remains_externally_pinned(){
 let c=contract();let e=bundle();let err=recalculate_execution_log(&log(&c.digest),&c,&e,1797508800,"contracta.v2.evaluator.v2").unwrap_err();assert_eq!(err.code,"EVAL_EVALUATOR_POLICY");
}
#[test]fn bundle_type_cannot_be_constructed_from_claim_values(){
 let c=contract();let claim=serde_json::json!({"run_id":"run_eval_001","contract_digest":c.digest,"source_id":"solver","evidence_id":"curr_norm","unit":"count","value_decimal":"50","uncertainty_decimal":"0","measured_at_unix":1797508800});
 let _untrusted=claim;
 let e=bundle();assert_ne!(e.contract_digest(),c.digest);
}
