//! Two-key run authorization and execution provenance verification.
use crate::execution_checkpoint::verify_execution_checkpoint;
use crate::execution_log::{verify_execution_log, ExecutionLogError};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const DOMAIN:&[u8]=b"contracta.v2.run-authorization.v1:";
const PROFILE:&str="contracta.v2.run-authorization.v1";
fn reject<T>(code:&'static str,message:impl Into<String>)->Result<T,ExecutionLogError>{Err(ExecutionLogError{code,message:message.into()})}
fn digest_ok(s:&str)->bool{s.strip_prefix("sha256:").map(|x|x.len()==64&&x.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))).unwrap_or(false)}
fn hex_ok(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn canonical(v:&Value)->Result<Vec<u8>,ExecutionLogError>{serde_json::to_vec(v).map_err(|e|ExecutionLogError{code:"PROVENANCE_CANONICALIZATION",message:e.to_string()})}

/// Verify a signed run authorization, its bound execution records, and the distinct-key terminal checkpoint.
/// Trust pins and evaluator allowlist are verifier policy inputs and are never read from the envelopes.
pub fn verify_execution_provenance(
 raw_log:&[u8],authorization_raw:&[u8],checkpoint_raw:&[u8],
 trusted_authorizer_fingerprint:&str,trusted_checkpoint_fingerprint:&str,
 allowed_evaluator_versions:&[&str],
)->Result<Value,ExecutionLogError>{
 let closures=verify_execution_log(raw_log)?;
 let text=std::str::from_utf8(authorization_raw).map_err(|_|ExecutionLogError{code:"PROVENANCE_ENCODING",message:"authorization must be ASCII".into()})?;
 if !text.is_ascii(){return reject("PROVENANCE_ENCODING","authorization must be ASCII");}
 let value:Value=serde_json::from_str(text).map_err(|e|ExecutionLogError{code:"PROVENANCE_CANONICALIZATION",message:e.to_string()})?;
 if canonical(&value)?!=authorization_raw{return reject("PROVENANCE_CANONICALIZATION","authorization is not canonical JSON");}
 let obj=value.as_object().ok_or_else(||ExecutionLogError{code:"PROVENANCE_SCHEMA",message:"authorization must be an object".into()})?;
 let expected:BTreeSet<&str>=["protocol_version","authorization_id","run_id","contract_digest","evaluator_semantic_version","evidence_digest","authorizer_fingerprint","public_key","signature"].into_iter().collect();
 let keys:BTreeSet<&str>=obj.keys().map(String::as_str).collect();
 if keys!=expected{return reject("PROVENANCE_SCHEMA","authorization must contain exactly the specified fields");}
 let get=|k:&str|->Result<&str,ExecutionLogError>{obj.get(k).and_then(Value::as_str).ok_or_else(||ExecutionLogError{code:"PROVENANCE_SCHEMA",message:format!("{k} must be a string")})};
 if get("protocol_version")?!=PROFILE{return reject("PROVENANCE_SCHEMA","unsupported authorization profile");}
 for k in ["authorization_id","run_id","evaluator_semantic_version"]{if get(k)?.is_empty(){return reject("PROVENANCE_SCHEMA",format!("{k} must be nonempty"));}}
 for k in ["contract_digest","evidence_digest","authorizer_fingerprint"]{if !digest_ok(get(k)?){return reject("PROVENANCE_SCHEMA",format!("{k} must be a SHA-256 digest"));}}
 let pub_hex=get("public_key")?;let sig_hex=get("signature")?;
 if !hex_ok(pub_hex,64)||!hex_ok(sig_hex,128){return reject("PROVENANCE_SCHEMA","public key or signature has invalid lowercase-hex length");}
 if !digest_ok(trusted_authorizer_fingerprint){return reject("PROVENANCE_TRUST","invalid external authorizer trust pin");}
 if get("authorizer_fingerprint")?!=trusted_authorizer_fingerprint{return reject("PROVENANCE_TRUST","authorizer does not match external trust pin");}
 let decode=|s:&str|->Vec<u8>{(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).expect("validated hex")).collect()};
 let pub_bytes=decode(pub_hex);let key_arr:[u8;32]=pub_bytes.as_slice().try_into().expect("validated public key length");
 let actual=format!("sha256:{:x}",Sha256::digest(&pub_bytes));
 if actual!=get("authorizer_fingerprint")?{return reject("PROVENANCE_KEY","authorizer fingerprint does not match public key");}
 let mut payload:Map<String,Value>=obj.clone();let sig_value=payload.remove("signature").and_then(|v|v.as_str().map(str::to_owned)).ok_or_else(||ExecutionLogError{code:"PROVENANCE_SCHEMA",message:"signature missing".into()})?;
 let vk=VerifyingKey::from_bytes(&key_arr).map_err(|_|ExecutionLogError{code:"PROVENANCE_KEY",message:"invalid Ed25519 public key".into()})?;
 let sig=Signature::from_slice(&decode(&sig_value)).map_err(|_|ExecutionLogError{code:"PROVENANCE_SCHEMA",message:"invalid signature encoding".into()})?;
 vk.verify(&[DOMAIN,&canonical(&Value::Object(payload))?].concat(),&sig).map_err(|_|ExecutionLogError{code:"PROVENANCE_SIGNATURE",message:"run authorization signature is invalid".into()})?;
 if !allowed_evaluator_versions.contains(&get("evaluator_semantic_version")?){return reject("PROVENANCE_POLICY","evaluator semantic version is not authorized by verifier policy");}
 if trusted_checkpoint_fingerprint==trusted_authorizer_fingerprint{return reject("PROVENANCE_ROLE_SEPARATION","authorizer and execution-attestor trust pins must be distinct");}
 let log_text=std::str::from_utf8(raw_log).expect("execution log verifier checked ASCII");
 let records:Vec<Value>=log_text[..log_text.len()-1].split('\n').map(|line|serde_json::from_str(line).expect("execution log verifier parsed records")).collect();
 for row in &records{
  if row["run_id"].as_str()!=Some(get("run_id")?)||row["contract_digest"].as_str()!=Some(get("contract_digest")?)
   ||row["evaluator_semantic_version"].as_str()!=Some(get("evaluator_semantic_version")?)
   ||row["evidence_digest"].as_str()!=Some(get("evidence_digest")?){
   return reject("PROVENANCE_BINDING","execution record differs from signed run authorization");
  }
 }
 let checkpoint=verify_execution_checkpoint(raw_log,checkpoint_raw,trusted_checkpoint_fingerprint)?;
 if checkpoint["signer_fingerprint"].as_str()==Some(actual.as_str()){return reject("PROVENANCE_ROLE_SEPARATION","execution attestor must use a distinct key");}
 Ok(serde_json::json!({
  "authorization_id":get("authorization_id")?,"run_id":get("run_id")?,
  "contract_digest":get("contract_digest")?,"evaluator_semantic_version":get("evaluator_semantic_version")?,
  "evidence_digest":get("evidence_digest")?,"authorizer_fingerprint":actual,
  "checkpoint_signer_fingerprint":checkpoint["signer_fingerprint"],
  "record_count":closures.len(),"final_closure_digest":closures.last()
 }))
}
