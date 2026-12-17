use contracta_core::execution_checkpoint::verify_execution_checkpoint;
use serde_json::Value;
use std::fs;
fn fixture()->Value{serde_json::from_slice(&fs::read("../../fixtures/v2/golden/execution-checkpoint-vectors.json").unwrap()).unwrap()}
fn encode_log(rows:&[Value])->Vec<u8>{let mut out=Vec::new();for row in rows{out.extend(serde_json::to_vec(row).unwrap());out.push(b'\n');}out}
fn encode_cp(cp:&Value)->Vec<u8>{serde_json::to_vec(cp).unwrap()}
#[test] fn rust_verifies_shared_signed_terminal_checkpoint(){let f=fixture();let log=encode_log(f["valid_records"].as_array().unwrap());let cp=encode_cp(&f["valid_checkpoint"]);let result=verify_execution_checkpoint(&log,&cp,f["trusted_fingerprint"].as_str().unwrap()).unwrap();assert_eq!(result["record_count"],3);assert_eq!(result["final_closure_digest"],f["valid_records"][2]["closure_digest"]);}
#[test] fn rust_consumes_shared_checkpoint_negative_vectors(){let f=fixture();let original=f["valid_records"].as_array().unwrap();let pin=f["trusted_fingerprint"].as_str().unwrap();for v in f["negative_vectors"].as_array().unwrap(){let mut rows=original.clone();let mut cp=f["valid_checkpoint"].clone();let mut trust=pin.to_string();match v["operation"].as_str().unwrap(){"truncate_log"=>{rows.pop();},"tamper_checkpoint_signature"=>cp["signature"]=Value::String("0".repeat(128)),"wrong_external_trust_pin"=>trust=format!("sha256:{}","9".repeat(64)),"alter_checkpoint_record_count"=>{cp["record_count"]=Value::from(2);cp["final_step_index"]=Value::from(1);},"replay_checkpoint_on_other_run"=>cp["run_id"]=Value::String("run_other".into()),"alter_checkpoint_final_closure"=>cp["final_closure_digest"]=Value::String(format!("sha256:{}","9".repeat(64))),x=>panic!("unknown operation {x}")}let e=verify_execution_checkpoint(&encode_log(&rows),&encode_cp(&cp),&trust).unwrap_err();assert_eq!(e.code,v["expected_code"].as_str().unwrap(),"{}",v["id"]);}}
#[test]
fn rust_rejects_noncanonical_checkpoint() {
    let f = fixture();
    let log = encode_log(f["valid_records"].as_array().unwrap());
    let mut raw = encode_cp(&f["valid_checkpoint"]);
    let needle = b"record_count";
    let pos = raw.windows(needle.len()).position(|w| w == needle).unwrap();
    raw.insert(pos - 1, b' ');
    assert_eq!(
        verify_execution_checkpoint(&log, &raw, f["trusted_fingerprint"].as_str().unwrap())
            .unwrap_err().code,
        "CHECKPOINT_CANONICALIZATION"
    );
}
