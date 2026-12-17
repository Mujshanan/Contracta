//! Contracta v2 canonical execution-record hash-chain verifier.
use serde_json::{Map,Value}; use sha2::{Digest,Sha256}; use std::collections::BTreeSet;
const DOMAIN:&[u8]=b"contracta.v2.execution-record.v1:"; const PROFILE:&str="contracta.v2.execution-log.v1";
const GENESIS:&str="sha256:0000000000000000000000000000000000000000000000000000000000000000";
#[derive(Debug,Clone,PartialEq,Eq)] pub struct ExecutionLogError{pub code:&'static str,pub message:String}
impl std::fmt::Display for ExecutionLogError{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"{}: {}",self.code,self.message)}}
impl std::error::Error for ExecutionLogError{}
fn err<T>(code:&'static str,message:impl Into<String>)->Result<T,ExecutionLogError>{Err(ExecutionLogError{code,message:message.into()})}
fn valid_digest(s:&str)->bool{s.strip_prefix("sha256:").map(|x|x.len()==64&&x.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))).unwrap_or(false)}
fn canonical(v:&Value)->Result<Vec<u8>,ExecutionLogError>{serde_json::to_vec(v).map_err(|e|ExecutionLogError{code:"LOG_CANONICALIZATION",message:e.to_string()})}
fn expected_keys()->BTreeSet<&'static str>{["protocol_version","evaluator_semantic_version","contract_digest","run_id","step_index","evidence_digest","source_attestations","selected_clause","verdict","assurance_grade","previous_closure_digest","closure_digest"].into_iter().collect()}
/// Verifies record shape, sequence and internal chain; not completeness or attestor identity.
pub fn verify_execution_log(raw:&[u8])->Result<Vec<String>,ExecutionLogError>{
 let text=std::str::from_utf8(raw).map_err(|_|ExecutionLogError{code:"LOG_ENCODING",message:"log must be ASCII".into()})?;
 if !text.is_ascii(){return err("LOG_ENCODING","log must be ASCII");}
 if !text.ends_with('\n')||text.contains('\r'){return err("LOG_CANONICALIZATION","log must use LF and end with LF");}
 let lines:Vec<&str>=text[..text.len()-1].split('\n').collect();
 if lines.is_empty()||lines.iter().any(|x|x.is_empty()){return err("LOG_CANONICALIZATION","empty log or blank record line");}
 let mut previous=GENESIS.to_string();let mut closures=Vec::new();
 for (expected_index,line) in lines.iter().enumerate(){
  let value:Value=serde_json::from_str(line).map_err(|e|ExecutionLogError{code:"LOG_CANONICALIZATION",message:e.to_string()})?;
  if canonical(&value)?!=line.as_bytes(){return err("LOG_CANONICALIZATION","record JSON is not canonical");}
  let obj=value.as_object().ok_or_else(||ExecutionLogError{code:"LOG_SCHEMA",message:"record must be an object".into()})?;
  let keys:BTreeSet<&str>=obj.keys().map(String::as_str).collect();if keys!=expected_keys(){return err("LOG_SCHEMA","record must contain exactly the specified fields");}
  let get=|k:&str|->Result<&str,ExecutionLogError>{obj.get(k).and_then(Value::as_str).ok_or_else(||ExecutionLogError{code:"LOG_SCHEMA",message:format!("{k} must be a string")})};
  if get("protocol_version")?!=PROFILE{return err("LOG_SCHEMA","unsupported execution-log profile");}
  for k in ["evaluator_semantic_version","run_id","selected_clause"]{if get(k)?.is_empty(){return err("LOG_SCHEMA",format!("{k} must be nonempty"));}}
  for k in ["contract_digest","evidence_digest","previous_closure_digest","closure_digest"]{if !valid_digest(get(k)?){return err("LOG_SCHEMA",format!("{k} must be a SHA-256 digest"));}}
  let index=obj.get("step_index").and_then(Value::as_u64).ok_or_else(||ExecutionLogError{code:"LOG_SCHEMA",message:"step_index must be a nonnegative integer".into()})?;
  if index!=expected_index as u64{return err("LOG_SEQUENCE","step_index must start at zero and increase by one");}
  if get("previous_closure_digest")?!=previous{return err("LOG_CHAIN","previous closure does not match prior record");}
  let att=obj.get("source_attestations").and_then(Value::as_array).ok_or_else(||ExecutionLogError{code:"LOG_SCHEMA",message:"source_attestations must be an array".into()})?;
  if att.iter().any(|v|v.as_str().map(|s|!valid_digest(s)).unwrap_or(true)){return err("LOG_SCHEMA","source_attestations must contain SHA-256 digests");}
  if !matches!(get("verdict")?,"PASS"|"FAIL"|"ABSTAIN"){return err("LOG_SCHEMA","invalid runtime verdict");}
  if !matches!(get("assurance_grade")?,"UNWITNESSED"|"SOURCE_ATTESTED"|"PARTIALLY_WITNESSED"|"WITNESSED"){return err("LOG_SCHEMA","invalid assurance grade");}
  let mut payload:Map<String,Value>=obj.clone();let claimed=payload.remove("closure_digest").and_then(|v|v.as_str().map(str::to_owned)).ok_or_else(||ExecutionLogError{code:"LOG_SCHEMA",message:"closure_digest missing".into()})?;
  let mut h=Sha256::new();h.update(DOMAIN);h.update(canonical(&Value::Object(payload))?);let actual=format!("sha256:{:x}",h.finalize());
  if claimed!=actual{return err("LOG_DIGEST","execution-record closure digest mismatch");}
  previous=claimed.clone();closures.push(claimed);
 }
 Ok(closures)
}
