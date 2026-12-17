use contracta_core::execution_sources::verify_execution_provenance_with_sources;
use serde_json::Value;
use std::fs;
fn f()->Value{serde_json::from_slice(&fs::read("../../fixtures/v2/golden/execution-source-attestation-vectors.json").unwrap()).unwrap()}
fn enc(v:&Value)->Vec<u8>{serde_json::to_vec(v).unwrap()}
fn verify(x:&Value,a:&Value,p:&Value,now:i64,consumed:&[String])->Result<Value,contracta_core::execution_log::ExecutionLogError>{
 verify_execution_provenance_with_sources(&[enc(&x["valid_record"]),b"\n".to_vec()].concat(),&enc(&x["valid_authorization"]),&enc(&x["valid_checkpoint"]),&vec![enc(a)],x["trusted_authorizer_fingerprint"].as_str().unwrap(),x["trusted_checkpoint_fingerprint"].as_str().unwrap(),&["contracta.v2.evaluator.v1"],p,now,consumed)
}
#[test]fn rust_verifies_source_attestation_and_bundle(){let x=f();let r=verify(&x,&x["valid_attestation"],&x["trusted_source_policies"],x["now_unix"].as_i64().unwrap(),&[]).unwrap();assert_eq!(r["source_count"],1);assert_eq!(r["evidence_digest"],x["evidence_digest"]);assert_eq!(r["source_attestation_digests"][0],x["attestation_digest"]);}
#[test]fn rust_consumes_shared_source_rejection_vectors(){let x=f();for v in x["negative_vectors"].as_array().unwrap(){let mut a=x["valid_attestation"].clone();let mut p=x["trusted_source_policies"].clone();let mut now=x["now_unix"].as_i64().unwrap();let mut consumed:Vec<String>=vec![];match v["operation"].as_str().unwrap(){"tamper_signature"=>a["signature"]=Value::String("0".repeat(128)),"wrong_source_pin"=>p[0]["fingerprint"]=Value::String(format!("sha256:{}","9".repeat(64))),"expired_measurement"=>p[0]["max_age_seconds"]=Value::from(1),"future_measurement"=>now=a["measured_at_unix"].as_i64().unwrap()-p[0]["future_skew_seconds"].as_i64().unwrap()-1,"unknown_calibration"=>p[0]["allowed_calibration_digests"]=Value::Array(vec![]),"unknown_unit"=>p[0]["quantities"]["displacement"]=Value::Array(vec![Value::String("m".into())]),"replay_nonce"=>consumed.push(a["nonce"].as_str().unwrap().to_string()),
"max_age_bool"=>p[0]["max_age_seconds"]=Value::Bool(true),
"max_age_float"=>p[0]["max_age_seconds"]=Value::from(1.0),
"max_age_overflow"=>p[0]["max_age_seconds"]=Value::from(u64::MAX),
"future_skew_negative"=>p[0]["future_skew_seconds"]=Value::from(-1),
"future_skew_string"=>p[0]["future_skew_seconds"]=Value::String("60".into()),
"measured_at_bool"=>a["measured_at_unix"]=Value::Bool(true),
"measured_at_float"=>a["measured_at_unix"]=Value::from(1.0),
"measured_at_negative"=>a["measured_at_unix"]=Value::from(-1),
"measured_at_overflow"=>a["measured_at_unix"]=Value::from(u64::MAX),
"negative_now"=>now=-1,
op=>panic!("unknown operation {op}")}let e=verify(&x,&a,&p,now,&consumed).unwrap_err();assert_eq!(e.code,v["expected_code"].as_str().unwrap(),"{}",v["id"]);}}

#[test]fn rust_rejects_duplicate_source_policy_ids(){let x=f();let mut p=x["trusted_source_policies"].clone();let duplicate=p[0].clone();p.as_array_mut().unwrap().push(duplicate);let e=verify(&x,&x["valid_attestation"],&p,x["now_unix"].as_i64().unwrap(),&[]).unwrap_err();assert_eq!(e.code,"SOURCE_POLICY");}

#[test]fn rust_typed_verifier_atomically_consumes_nonce_in_persistent_ledger(){
 use contracta_core::execution_sources::verify_execution_provenance_with_sources_typed_and_ledger;
 use contracta_core::nonce_ledger::NonceLedger;
 use std::time::{SystemTime,UNIX_EPOCH};
 let x=f();let path=std::env::temp_dir().join(format!("contracta-source-e2e-{}-{}.sqlite",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
 let ledger=NonceLedger::open(&path).unwrap();
 let args_log=[enc(&x["valid_record"]),b"\n".to_vec()].concat();let auth=enc(&x["valid_authorization"]);let cp=enc(&x["valid_checkpoint"]);let att=vec![enc(&x["valid_attestation"])];
 let verify=||verify_execution_provenance_with_sources_typed_and_ledger(&args_log,&auth,&cp,&att,x["trusted_authorizer_fingerprint"].as_str().unwrap(),x["trusted_checkpoint_fingerprint"].as_str().unwrap(),&["contracta.v2.evaluator.v1"],&x["trusted_source_policies"],x["now_unix"].as_i64().unwrap(),&ledger);
 let first=verify();assert!(first.is_ok(), "first verification failed: {:?}", first.err());assert_eq!(ledger.consumed_count().unwrap(),1);
 let err=verify().unwrap_err();assert_eq!(err.code,"SOURCE_REPLAY");
 drop(ledger);let _=std::fs::remove_file(path);
}
