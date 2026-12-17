use contracta_core::v2::verify_signed_contract;
use contracta_core::execution_sources::{verify_execution_provenance_with_sources_typed,VerifiedEvidenceBundle};
use contracta_core::execution_verdict::recalculate_execution_log;
use serde_json::{json,Value};
use ed25519_dalek::{Signer,SigningKey};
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


fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn canonical(v:&Value)->Vec<u8>{serde_json::to_vec(v).unwrap()}
fn fingerprint(key:&SigningKey)->String{format!("sha256:{:x}",Sha256::digest(key.verifying_key().to_bytes()))}
#[test]
fn rust_positive_signed_provenance_recalculates_pass_fail_and_abstain(){
 let root="../../fixtures/v2/golden";
 let source=fs::read(format!("{root}/at32-e2e.contracta")).unwrap();
 let manifest=fs::read(format!("{root}/at32-e2e.manifest.json")).unwrap();
 let contract=verify_signed_contract(&source,&manifest,"sha256:56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c",None).unwrap();
 let source_seed:[u8;32]=(32u8..64).collect::<Vec<_>>().try_into().unwrap();
 let auth_seed:[u8;32]=(64u8..96).collect::<Vec<_>>().try_into().unwrap();
 let checkpoint_seed:[u8;32]=(96u8..128).collect::<Vec<_>>().try_into().unwrap();
 let source_key=SigningKey::from_bytes(&source_seed);
 let auth_key=SigningKey::from_bytes(&auth_seed);
 let checkpoint_key=SigningKey::from_bytes(&checkpoint_seed);
 let source_fp=fingerprint(&source_key);
 let auth_fp=fingerprint(&auth_key);
 let checkpoint_fp=fingerprint(&checkpoint_key);
 let source_pub=hex(&source_key.verifying_key().to_bytes());
 let auth_pub=hex(&auth_key.verifying_key().to_bytes());
 let checkpoint_pub=hex(&checkpoint_key.verifying_key().to_bytes());
 let now=1797508800i64;
 let calibration=format!("sha256:{}","a".repeat(64));
 for (case,value,evidence_id,expected,clause) in [
  ("pass","50","curr_norm","PASS","pass_small"),
  ("fail","150","curr_norm","FAIL","fail_large"),
  ("abstain","50","aux_norm","ABSTAIN","pass_small"),
 ]{
  let run_id=format!("at32_e2e_{case}");
  let nonce=format!("at32-e2e-{case}-nonce");
  let mut att=json!({
   "protocol_version":"contracta.v2.source-attestation.v1","attestation_id":format!("att_{case}"),
   "source_id":"solver","source_fingerprint":source_fp,"run_id":run_id,"contract_digest":contract.digest,
   "evidence_id":evidence_id,"quantity":"norm","unit":"count","value_decimal":value,
   "uncertainty_decimal":"0","measured_at_unix":now,"calibration_digest":calibration,
   "method_id":"deterministic-fixture","nonce":nonce,"public_key":source_pub
  });
  let att_sig=source_key.sign(&[b"contracta.v2.source-attestation.v1:".as_slice(),canonical(&att).as_slice()].concat());
  att["signature"]=Value::String(hex(&att_sig.to_bytes()));
  let mut att_unsigned=att.clone();att_unsigned.as_object_mut().unwrap().remove("signature");
  let att_digest=format!("sha256:{:x}",Sha256::digest([b"contracta.v2.source-attestation.v1:".as_slice(),canonical(&att_unsigned).as_slice()].concat()));
  let evidence_manifest=json!({"protocol_version":"contracta.v2.evidence-bundle.v1","run_id":run_id,
   "contract_digest":contract.digest,"attestation_digests":[att_digest]});
  let evidence_digest=format!("sha256:{:x}",Sha256::digest([b"contracta.v2.evidence-bundle.v1:".as_slice(),canonical(&evidence_manifest).as_slice()].concat()));
  let mut record=json!({"protocol_version":"contracta.v2.execution-log.v1",
   "evaluator_semantic_version":"contracta.v2.evaluator.v1","contract_digest":contract.digest,
   "run_id":run_id,"evidence_digest":evidence_digest,"source_attestations":[att_digest],
   "selected_clause":clause,"verdict":expected,"assurance_grade":"SOURCE_ATTESTED",
   "step_index":0,"previous_closure_digest":GENESIS});
  let closure=format!("sha256:{:x}",Sha256::digest([DOMAIN,canonical(&record).as_slice()].concat()));
  record["closure_digest"]=Value::String(closure.clone());
  let mut raw_log=canonical(&record);raw_log.push(b'\\n');
  let mut authorization=json!({"protocol_version":"contracta.v2.run-authorization.v1",
   "authorization_id":format!("auth_{case}"),"run_id":run_id,"contract_digest":contract.digest,
   "evaluator_semantic_version":"contracta.v2.evaluator.v1","evidence_digest":evidence_digest,
   "authorizer_fingerprint":auth_fp,"public_key":auth_pub});
  let auth_sig=auth_key.sign(&[b"contracta.v2.run-authorization.v1:".as_slice(),canonical(&authorization).as_slice()].concat());
  authorization["signature"]=Value::String(hex(&auth_sig.to_bytes()));
  let mut checkpoint=json!({"protocol_version":"contracta.v2.execution-checkpoint.v1",
   "run_id":run_id,"contract_digest":contract.digest,"record_count":1,"final_step_index":0,
   "final_closure_digest":closure,"signer_fingerprint":checkpoint_fp,"public_key":checkpoint_pub});
  let checkpoint_sig=checkpoint_key.sign(&[b"contracta.v2.execution-checkpoint.v1:".as_slice(),canonical(&checkpoint).as_slice()].concat());
  checkpoint["signature"]=Value::String(hex(&checkpoint_sig.to_bytes()));
  let policy=json!({"source_id":"solver","fingerprint":source_fp,"quantities":{"norm":["count"]},
   "allowed_methods":["deterministic-fixture"],"allowed_calibration_digests":[calibration],
   "max_age_seconds":3600,"future_skew_seconds":0,"expected_nonce":nonce});
  let policies=json!([policy]);
  let bundle=verify_execution_provenance_with_sources_typed(&raw_log,&canonical(&authorization),
   &canonical(&checkpoint),&vec![canonical(&att)],&auth_fp,&checkpoint_fp,
   &["contracta.v2.evaluator.v1"],&policies,now,&[]).unwrap();
  let result=recalculate_execution_log(&raw_log,&contract,&bundle,now,"contracta.v2.evaluator.v1").unwrap();
  assert_eq!(result.len(),1,"{case}");
  assert_eq!(result[0].verdict,expected,"{case}");
  assert_eq!(result[0].selected_clause,clause,"{case}");
 }
}
