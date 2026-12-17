use contracta_core::v2::verify_signed_contract;
use contracta_core::execution_sources::{verify_execution_provenance_with_sources_typed,VerifiedEvidenceBundle};
use contracta_core::execution_verdict::recalculate_execution_log;
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::fs;
const GENESIS:&str="sha256:0000000000000000000000000000000000000000000000000000000000000000";
const DOMAIN:&[u8]=b"contracta.v2.execution-record.v1:";
fn fixture()->Value{serde_json::from_slice(&fs::read("../../fixtures/v2/golden/execution-source-attestation-vectors.json").unwrap()).unwrap()}
fn verdict_fixture()->Value{serde_json::from_slice(&fs::read("../../fixtures/v2/golden/independent-verdict-vectors.json").unwrap()).unwrap()}
fn enc(v:&Value)->Vec<u8>{serde_json::to_vec(v).unwrap()}
fn bundle()->VerifiedEvidenceBundle{
 let x=fixture();
 verify_execution_provenance_with_sources_typed(&[enc(&x["valid_record"]),b"\n".to_vec()].concat(),&enc(&x["valid_authorization"]),&enc(&x["valid_checkpoint"]),&vec![enc(&x["valid_attestation"])],
 x["trusted_authorizer_fingerprint"].as_str().unwrap(),x["trusted_checkpoint_fingerprint"].as_str().unwrap(),&["contracta.v2.evaluator.v1"],&x["trusted_source_policies"],x["now_unix"].as_i64().unwrap(),&[]).unwrap()
}
fn contract()->contracta_core::v2::VerifiedContract{
 let p="../../fixtures/v2/golden";let s=fs::read(format!("{p}/minimal.contracta")).unwrap();let m=fs::read(format!("{p}/minimal.manifest.json")).unwrap();let g:Value=serde_json::from_slice(&fs::read(format!("{p}/golden-vectors.json")).unwrap()).unwrap();verify_signed_contract(&s,&m,g["trust_pin"].as_str().unwrap(),None).unwrap()
}
fn log(run:&str,d:&str,evidence:&str,refs:Vec<Value>)->Vec<u8>{
 let mut r=serde_json::json!({"protocol_version":"contracta.v2.execution-log.v1","evaluator_semantic_version":"contracta.v2.evaluator.v1","contract_digest":d,"run_id":run,"evidence_digest":evidence,"source_attestations":refs,"selected_clause":"pass_small","verdict":"PASS","assurance_grade":"SOURCE_ATTESTED","step_index":0,"previous_closure_digest":GENESIS});
 let mut b=DOMAIN.to_vec();b.extend_from_slice(&serde_json::to_vec(&r).unwrap());r["closure_digest"]=Value::String(format!("sha256:{:x}",Sha256::digest(b)));let mut out=serde_json::to_vec(&r).unwrap();out.push(b'\n');out
}
#[test]fn rust_consumes_shared_verified_bundle_binding_vectors(){
 let c=contract();let e=bundle();let f=verdict_fixture();
 for v in f["verified_bundle_negative_vectors"].as_array().unwrap(){
  let mut run=e.run_id().to_string();let mut digest=e.evidence_digest().to_string();let mut refs=e.source_attestation_digests().to_vec();
  match v["operation"].as_str().unwrap(){"run_mismatch"=>run="other_run".into(),"digest_mismatch"=>digest=format!("sha256:{}","2".repeat(64)),"attestation_set_mismatch"=>refs.clear(),"contract_mismatch"=>{},op=>panic!("unknown operation {op}")}
  let err=recalculate_execution_log(&log(&run,&c.digest,&digest,refs),&c,&e,1797508800,"contracta.v2.evaluator.v1").unwrap_err();
  assert_eq!(err.code,v["expected_code"].as_str().unwrap(),"{}",v["id"]);
 }
}
#[test]fn rust_rejects_unpinned_evaluator_version_before_bundle_recalculation(){
 let c=contract();let e=bundle();let err=recalculate_execution_log(&log(e.run_id(),&c.digest,e.evidence_digest(),e.source_attestation_digests().to_vec()),&c,&e,1797508800,"contracta.v2.evaluator.v2").unwrap_err();assert_eq!(err.code,"EVAL_EVALUATOR_POLICY");
}
