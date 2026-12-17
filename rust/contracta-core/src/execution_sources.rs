//! Signed source-attestation and evidence-bundle verification.
use crate::execution_log::ExecutionLogError;
use crate::execution_provenance::verify_execution_provenance;
use ed25519_dalek::{Signature,Verifier,VerifyingKey};
use serde_json::{Map,Value};
use sha2::{Digest,Sha256};
use std::collections::BTreeSet;

const DOMAIN:&[u8]=b"contracta.v2.source-attestation.v1:";
const PROFILE:&str="contracta.v2.source-attestation.v1";
const BUNDLE_DOMAIN:&[u8]=b"contracta.v2.evidence-bundle.v1:";
const BUNDLE_PROFILE:&str="contracta.v2.evidence-bundle.v1";
fn reject<T>(code:&'static str,message:impl Into<String>)->Result<T,ExecutionLogError>{Err(ExecutionLogError{code,message:message.into()})}
fn digest_ok(s:&str)->bool{s.strip_prefix("sha256:").map(|x|x.len()==64&&x.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))).unwrap_or(false)}
fn hex_ok(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn decimal_ok(s:&str)->bool{
 if s.is_empty()||s.starts_with('+')||s.starts_with('-')||s.contains('e')||s.contains('E'){return false;}
 let mut parts=s.split('.');let whole=parts.next().unwrap_or("");let frac=parts.next();
 if whole.is_empty()||!whole.bytes().all(|b|b.is_ascii_digit())||(whole.len()>1&&whole.starts_with('0')){return false;}
 match frac{None=>true,Some(f)=>!f.is_empty()&&f.bytes().all(|b|b.is_ascii_digit())&&!f.ends_with('0')&&parts.next().is_none()}
}
fn canonical(v:&Value)->Result<Vec<u8>,ExecutionLogError>{serde_json::to_vec(v).map_err(|e|ExecutionLogError{code:"SOURCE_CANONICALIZATION",message:e.to_string()})}
fn decode(s:&str)->Vec<u8>{(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).expect("validated lowercase hex")).collect()}
fn get<'a>(o:&'a Map<String,Value>,k:&str)->Result<&'a str,ExecutionLogError>{o.get(k).and_then(Value::as_str).ok_or_else(||ExecutionLogError{code:"SOURCE_SCHEMA",message:format!("{k} must be a string")})}
fn parse_attestation(raw:&[u8])->Result<(Value,Map<String,Value>),ExecutionLogError>{
 let text=std::str::from_utf8(raw).map_err(|_|ExecutionLogError{code:"SOURCE_ENCODING",message:"attestation must be ASCII".into()})?;
 if !text.is_ascii(){return reject("SOURCE_ENCODING","attestation must be ASCII");}
 let v:Value=serde_json::from_str(text).map_err(|e|ExecutionLogError{code:"SOURCE_CANONICALIZATION",message:e.to_string()})?;
 if canonical(&v)?!=raw{return reject("SOURCE_CANONICALIZATION","attestation JSON is not canonical");}
 let o=v.as_object().cloned().ok_or_else(||ExecutionLogError{code:"SOURCE_SCHEMA",message:"attestation must be an object".into()})?;
 let expected:BTreeSet<&str>=["protocol_version","attestation_id","source_id","source_fingerprint","run_id","contract_digest","evidence_id","quantity","unit","value_decimal","uncertainty_decimal","measured_at_unix","calibration_digest","method_id","nonce","public_key","signature"].into_iter().collect();
 let keys:BTreeSet<&str>=o.keys().map(String::as_str).collect();if keys!=expected{return reject("SOURCE_SCHEMA","attestation must contain exactly the specified fields");}
 Ok((v,o))
}
fn verify_one(raw:&[u8],policy:&Value,run_id:&str,contract:&str,now:i64,consumed:&[String])->Result<Value,ExecutionLogError>{
 let (_v,o)=parse_attestation(raw)?;
 if get(&o,"protocol_version")?!=PROFILE{return reject("SOURCE_SCHEMA","unsupported source-attestation profile");}
 for k in ["attestation_id","source_id","run_id","evidence_id","quantity","unit","value_decimal","uncertainty_decimal","method_id","nonce","public_key","signature","source_fingerprint","contract_digest","calibration_digest"]{let s=get(&o,k)?;if s.is_empty(){return reject("SOURCE_SCHEMA",format!("{k} must be nonempty"));}}
 for k in ["source_fingerprint","contract_digest","calibration_digest"]{if !digest_ok(get(&o,k)?){return reject("SOURCE_SCHEMA",format!("{k} must be a SHA-256 digest"));}}
 if !decimal_ok(get(&o,"value_decimal")?)||!decimal_ok(get(&o,"uncertainty_decimal")?){return reject("SOURCE_SCHEMA","measurement and uncertainty must be canonical nonnegative decimals");}
 let measured=o.get("measured_at_unix").and_then(Value::as_i64).filter(|x|*x>=0).ok_or_else(||ExecutionLogError{code:"SOURCE_SCHEMA",message:"measured_at_unix must be a nonnegative signed-64-bit integer".into()})?;
 if get(&o,"run_id")?!=run_id||get(&o,"contract_digest")?!=contract{return reject("SOURCE_BINDING","source attestation belongs to another run or contract");}
 if policy["source_id"].as_str()!=Some(get(&o,"source_id")?){return reject("SOURCE_POLICY","no matching external source policy");}
 if policy["fingerprint"].as_str()!=Some(get(&o,"source_fingerprint")?){return reject("SOURCE_TRUST","source fingerprint does not match external source policy");}
 let pub_hex=get(&o,"public_key")?;let sig_hex=get(&o,"signature")?;
 if !hex_ok(pub_hex,64)||!hex_ok(sig_hex,128){return reject("SOURCE_SCHEMA","public key or signature has invalid lowercase-hex length");}
 let pubkey=decode(pub_hex);let key:[u8;32]=pubkey.as_slice().try_into().expect("validated key length");
 let actual=format!("sha256:{:x}",Sha256::digest(&pubkey));if actual!=get(&o,"source_fingerprint")?{return reject("SOURCE_KEY","source fingerprint does not match public key");}
 let mut payload=o.clone();let sig_text=payload.remove("signature").and_then(|v|v.as_str().map(str::to_owned)).ok_or_else(||ExecutionLogError{code:"SOURCE_SCHEMA",message:"signature missing".into()})?;
 let vk=VerifyingKey::from_bytes(&key).map_err(|_|ExecutionLogError{code:"SOURCE_KEY",message:"invalid Ed25519 public key".into()})?;
 let sig=Signature::from_slice(&decode(&sig_text)).map_err(|_|ExecutionLogError{code:"SOURCE_SCHEMA",message:"invalid signature encoding".into()})?;
 vk.verify(&[DOMAIN,&canonical(&Value::Object(payload.clone()))?].concat(),&sig).map_err(|_|ExecutionLogError{code:"SOURCE_SIGNATURE",message:"source attestation signature is invalid".into()})?;
 let allowed=policy["quantities"][get(&o,"quantity")?].as_array().map(|a|a.iter().any(|x|x.as_str()==Some(get(&o,"unit").unwrap_or("")))).unwrap_or(false);
 if !allowed{return reject("SOURCE_POLICY","quantity/unit pair is not allowed by source policy");}
 if !policy["allowed_methods"].as_array().map(|a|a.iter().any(|x|x.as_str()==Some(get(&o,"method_id").unwrap_or("")))).unwrap_or(false){return reject("SOURCE_POLICY","measurement method is not allowed");}
 if !policy["allowed_calibration_digests"].as_array().map(|a|a.iter().any(|x|x.as_str()==Some(get(&o,"calibration_digest").unwrap_or("")))).unwrap_or(false){return reject("SOURCE_CALIBRATION","calibration reference is not trusted by source policy");}
 let nonce=get(&o,"nonce")?;
 if policy["expected_nonce"].as_str()!=Some(nonce)||consumed.iter().any(|x|x==nonce){return reject("SOURCE_REPLAY","nonce is not the expected fresh challenge");}
 let max=policy["max_age_seconds"].as_i64().filter(|x|*x>=0)
  .ok_or_else(||ExecutionLogError{code:"SOURCE_POLICY",message:"max_age_seconds must be a nonnegative signed-64-bit integer".into()})?;
 let future=policy["future_skew_seconds"].as_i64().filter(|x|*x>=0)
  .ok_or_else(||ExecutionLogError{code:"SOURCE_POLICY",message:"future_skew_seconds must be a nonnegative signed-64-bit integer".into()})?;
 let age=now.checked_sub(measured).ok_or_else(||ExecutionLogError{code:"SOURCE_TIME",message:"measurement age calculation overflowed".into()})?;
 if (age < 0 && age.unsigned_abs() > future as u64) || age > max{return reject("SOURCE_FRESHNESS","measurement is outside configured freshness window");}
 let digest=format!("sha256:{:x}",Sha256::digest([DOMAIN,&canonical(&Value::Object(payload))?].concat()));
 Ok(serde_json::json!({"attestation_digest":digest,"source_id":get(&o,"source_id")?,"run_id":get(&o,"run_id")?,"contract_digest":get(&o,"contract_digest")?,"evidence_id":get(&o,"evidence_id")?,"quantity":get(&o,"quantity")?,"unit":get(&o,"unit")?,"value_decimal":get(&o,"value_decimal")?,"uncertainty_decimal":get(&o,"uncertainty_decimal")?,"measured_at_unix":measured,"calibration_digest":get(&o,"calibration_digest")?,"nonce":nonce}))
}

/// Verifier-issued evidence capability. Fields are private so callers cannot
/// construct or mutate trusted claims outside this module.
#[derive(Debug, Clone)]
pub struct VerifiedEvidenceBundle {
    pub(crate) data: Value,
}
impl VerifiedEvidenceBundle {
    pub fn run_id(&self) -> &str { self.data["run_id"].as_str().unwrap_or("") }
    pub fn contract_digest(&self) -> &str { self.data["contract_digest"].as_str().unwrap_or("") }
    pub fn evidence_digest(&self) -> &str { self.data["evidence_digest"].as_str().unwrap_or("") }
    pub fn source_attestation_digests(&self) -> &[Value] {
        self.data["source_attestation_digests"].as_array().map(Vec::as_slice).unwrap_or(&[])
    }
    pub fn source_claims(&self) -> &[Value] {
        self.data["source_claims"].as_array().map(Vec::as_slice).unwrap_or(&[])
    }
}

/// Verify source claims, run authorization, execution records, and checkpoint.
/// Policies, current time, and consumed nonce state are external verifier inputs.
pub fn verify_execution_provenance_with_sources(
 raw_log:&[u8],authorization_raw:&[u8],checkpoint_raw:&[u8],source_attestations:&[Vec<u8>],
 trusted_authorizer:&str,trusted_checkpoint:&str,allowed_evaluators:&[&str],
 source_policies:&Value,now_unix:i64,consumed_nonces:&[String],
)->Result<Value,ExecutionLogError>{
 if now_unix < 0 { return reject("SOURCE_TIME","now_unix must be nonnegative"); }
 let base=verify_execution_provenance(raw_log,authorization_raw,checkpoint_raw,trusted_authorizer,trusted_checkpoint,allowed_evaluators)?;
 let policies=source_policies.as_array().ok_or_else(||ExecutionLogError{code:"SOURCE_POLICY",message:"source policies must be an array".into()})?;
 if policies.is_empty(){return reject("SOURCE_POLICY","at least one trusted source policy is required");}
 let mut policy_ids=BTreeSet::new();
 for policy in policies {
  let sid=policy["source_id"].as_str().filter(|s|!s.is_empty()).ok_or_else(||ExecutionLogError{code:"SOURCE_POLICY",message:"each source policy must have a nonempty source_id".into()})?;
  if !policy_ids.insert(sid.to_string()){return reject("SOURCE_POLICY","duplicate source_id in external trust policy");}
 }
 let mut verified=Vec::new();let mut nonces:BTreeSet<String>=consumed_nonces.iter().cloned().collect();let mut ids=BTreeSet::new();
 for raw in source_attestations{
  let (_v,o)=parse_attestation(raw)?;let sid=get(&o,"source_id")?;
  let policy=policies.iter().find(|p|p["source_id"].as_str()==Some(sid)).ok_or_else(||ExecutionLogError{code:"SOURCE_POLICY",message:"source is not present in external trust policy".into()})?;
  let used:Vec<String>=nonces.iter().cloned().collect();
  let item=verify_one(raw,policy,base["run_id"].as_str().unwrap(),base["contract_digest"].as_str().unwrap(),now_unix,&used)?;
  let nonce=item["nonce"].as_str().unwrap().to_string();let id=get(&o,"attestation_id")?.to_string();
  if !nonces.insert(nonce)||!ids.insert(id){return reject("SOURCE_REPLAY","duplicate nonce or attestation identifier");}
  verified.push(item);
 }
 if verified.is_empty(){return reject("SOURCE_MISSING","no source attestations were supplied");}
 let mut digests:Vec<String>=verified.iter().map(|x|x["attestation_digest"].as_str().unwrap().to_string()).collect();digests.sort();
 if digests.windows(2).any(|w|w[0]==w[1]){return reject("SOURCE_REPLAY","duplicate source attestation");}
 let manifest=serde_json::json!({"protocol_version":BUNDLE_PROFILE,"run_id":base["run_id"],"contract_digest":base["contract_digest"],"attestation_digests":digests});
 let evidence=format!("sha256:{:x}",Sha256::digest([BUNDLE_DOMAIN,&canonical(&manifest)?].concat()));
 if base["evidence_digest"].as_str()!=Some(evidence.as_str()){return reject("SOURCE_BUNDLE_BINDING","verified source set does not match signed evidence digest");}
 let text=std::str::from_utf8(raw_log).expect("execution log verified ASCII");
 let rows:Vec<Value>=text[..text.len()-1].split('\n').map(|s|serde_json::from_str(s).expect("execution log verified JSON")).collect();
 for row in &rows{
  if row["source_attestations"]!=manifest["attestation_digests"]{return reject("SOURCE_LOG_BINDING","execution record source references differ from verified source attestations");}
 }
 let mut result=base.as_object().unwrap().clone();
 result.insert("source_attestation_digests".into(),manifest["attestation_digests"].clone());
 result.insert("source_count".into(),Value::from(verified.len()));
 result.insert("source_claims".into(),Value::Array(verified));
 result.insert("evidence_digest".into(),Value::String(evidence));
 Ok(Value::Object(result))
}


/// Secure typed entry point for verdict recalculation. The returned capability
/// can only be constructed by successful source, authorization, log and checkpoint verification.
pub fn verify_execution_provenance_with_sources_typed(
 raw_log:&[u8],authorization_raw:&[u8],checkpoint_raw:&[u8],source_attestations:&[Vec<u8>],
 trusted_authorizer:&str,trusted_checkpoint:&str,allowed_evaluators:&[&str],
 source_policies:&Value,now_unix:i64,consumed_nonces:&[String],
)->Result<VerifiedEvidenceBundle,ExecutionLogError>{
 let data=verify_execution_provenance_with_sources(raw_log,authorization_raw,checkpoint_raw,source_attestations,
  trusted_authorizer,trusted_checkpoint,allowed_evaluators,source_policies,now_unix,consumed_nonces)?;
 Ok(VerifiedEvidenceBundle{data})
}


/// Recommended production entry point: verify the full evidence bundle, then atomically
/// consume every source nonce in the durable ledger before issuing the capability.
/// A crash after commit but before response fails closed: the same nonce cannot be retried.
pub fn verify_execution_provenance_with_sources_typed_and_ledger(
 raw_log:&[u8],authorization_raw:&[u8],checkpoint_raw:&[u8],source_attestations:&[Vec<u8>],
 trusted_authorizer:&str,trusted_checkpoint:&str,allowed_evaluators:&[&str],
 source_policies:&Value,now_unix:i64,ledger:&crate::nonce_ledger::NonceLedger,
)->Result<VerifiedEvidenceBundle,ExecutionLogError>{
 let data=verify_execution_provenance_with_sources(raw_log,authorization_raw,checkpoint_raw,source_attestations,
  trusted_authorizer,trusted_checkpoint,allowed_evaluators,source_policies,now_unix,&[])?;
 let claims=data["source_claims"].as_array().ok_or_else(||ExecutionLogError{code:"SOURCE_SCHEMA",message:"verified source claims missing".into()})?;
 let mut uses=Vec::with_capacity(claims.len());
 for claim in claims {
  let field=|name:&str|claim[name].as_str().map(str::to_owned).ok_or_else(||ExecutionLogError{code:"SOURCE_SCHEMA",message:format!("verified source claim missing {name}")});
  uses.push(crate::nonce_ledger::NonceUse{
   source_id:field("source_id")?, nonce:field("nonce")?, run_id:field("run_id")?,
   contract_digest:field("contract_digest")?, attestation_digest:field("attestation_digest")?,
   consumed_at_unix:now_unix,
  });
 }
 ledger.consume_batch(&uses).map_err(|e|ExecutionLogError{code:e.code,message:e.message})?;
 Ok(VerifiedEvidenceBundle{data})
}

pub fn verify_execution_provenance_with_sources_typed_and_issued_challenges(
 raw_log:&[u8],authorization_raw:&[u8],checkpoint_raw:&[u8],source_attestations:&[Vec<u8>],
 trusted_authorizer:&str,trusted_checkpoint:&str,allowed_evaluators:&[&str],
 source_policies:&Value,now_unix:i64,ledger:&crate::nonce_ledger::NonceLedger,
)->Result<VerifiedEvidenceBundle,ExecutionLogError>{
 let data=verify_execution_provenance_with_sources(raw_log,authorization_raw,checkpoint_raw,source_attestations,
  trusted_authorizer,trusted_checkpoint,allowed_evaluators,source_policies,now_unix,&[])?;
 let claims=data["source_claims"].as_array().ok_or_else(||ExecutionLogError{code:"SOURCE_SCHEMA",message:"verified source claims missing".into()})?;
 let mut uses=Vec::with_capacity(claims.len());
 for claim in claims {
  let field=|name:&str|claim[name].as_str().map(str::to_owned).ok_or_else(||ExecutionLogError{code:"SOURCE_SCHEMA",message:format!("verified source claim missing {name}")});
  uses.push(crate::nonce_ledger::NonceUse{
   source_id:field("source_id")?, nonce:field("nonce")?, run_id:field("run_id")?,
   contract_digest:field("contract_digest")?, attestation_digest:field("attestation_digest")?,
   consumed_at_unix:now_unix,
  });
 }
 ledger.consume_issued_batch(&uses).map_err(|e|ExecutionLogError{code:e.code,message:e.message})?;
 Ok(VerifiedEvidenceBundle{data})
}
