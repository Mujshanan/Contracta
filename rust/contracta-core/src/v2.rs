//! Isolated Contracta v2 Text Grammar v1 parser.
use serde_json::{json, Map, Number, Value};
use std::collections::BTreeSet;

pub const MAX_DOCUMENT_BYTES: usize = 65_536;
pub const MAX_LINE_BYTES: usize = 384;
pub const MAX_UINT: u64 = i64::MAX as u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Error { pub code: &'static str, pub message: String }
impl V2Error {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}
impl std::fmt::Display for V2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for V2Error {}
fn err<T>(code: &'static str, message: impl Into<String>) -> Result<T, V2Error> {
    Err(V2Error::new(code, message))
}
fn ident(s: &str) -> bool {
    let b=s.as_bytes();
    !b.is_empty() && b.len()<=64 && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c==b'_')
}
fn uint(s:&str, field:&str, positive:bool)->Result<u64,V2Error>{
    if s.is_empty() || (s.len()>1 && s.starts_with('0')) || !s.bytes().all(|b|b.is_ascii_digit()){
        return err("LEXICAL_FORBIDDEN",format!("{field} must be a canonical nonnegative integer"));
    }
    let n=match s.parse::<u64>(){Ok(n) if n<=MAX_UINT=>n,_=>return err("STATIC_VALIDATION",format!("{field} is outside its permitted range"))};
    if positive && n==0{return err("STATIC_VALIDATION",format!("{field} must be positive"));}
    Ok(n)
}
fn digest(s:&str)->bool{
    s.strip_prefix("sha256:").map(|x|x.len()==64 && x.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))).unwrap_or(false)
}
fn clause<'a>(line:&'a str, expected:usize, section:&str)->Result<&'a str,V2Error>{
    let (n,rest)=line.split_once(' ').ok_or_else(||V2Error::new("GRAMMAR",format!("invalid clause syntax in {section}")))?;
    if n.is_empty() || !n.bytes().all(|b|b.is_ascii_digit()) || n.starts_with('0'){
        return err("GRAMMAR",format!("invalid clause number in {section}"));
    }
    let number=n.parse::<usize>().unwrap_or(usize::MAX);
    if number<=expected{return err("GRAMMAR_DUPLICATE",format!("duplicate clause number in {section}"));}
    if number!=expected+1{return err("GRAMMAR_SEQUENCE",format!("nonsequential clause number in {section}"));}
    Ok(rest)
}
fn section<'a>(lines:&'a [&'a str],pos:usize,name:&str)->Result<(Vec<&'a str>,usize),V2Error>{
    if lines.get(pos).copied()!=Some(&format!("[{name}]")){return err("GRAMMAR_SECTION",format!("expected section [{name}]"));}
    let seal=format!("-- end {name} --"); let mut out=Vec::new(); let mut i=pos+1;
    while i<lines.len() && lines[i]!=seal{
        out.push(clause(lines[i],out.len(),name)?);
        if out.len()>64{return err("INPUT_LIMIT",format!("section {name} exceeds clause limit"));}
        i+=1;
    }
    if i>=lines.len()||out.is_empty(){return err("GRAMMAR_SECTION",format!("missing seal or empty section {name}"));}
    Ok((out,i+1))
}
fn pref<'a>(s:&'a str,p:&str,what:&str)->Result<&'a str,V2Error>{
    s.strip_prefix(p).ok_or_else(||V2Error::new("GRAMMAR",format!("expected {what}")))
}
pub fn parse_contract_body(raw:&[u8])->Result<Value,V2Error>{
    if raw.len()>MAX_DOCUMENT_BYTES{return err("INPUT_LIMIT","document exceeds 65536 bytes");}
    let text=std::str::from_utf8(raw).map_err(|_|V2Error::new("LEXICAL_ASCII","source must be ASCII"))?;
    if !text.is_ascii(){return err("LEXICAL_ASCII","source must be ASCII");}
    if text.contains('\r'){return err("LINE_ENDING","only LF line endings are permitted");}
    if !text.ends_with('\n'){return err("GRAMMAR","body must end with one LF");}
    let lines:Vec<&str>=text[..text.len()-1].split('\n').collect();
    if lines.iter().any(|x|x.is_empty()){return err("GRAMMAR","blank lines are forbidden");}
    for (i,line) in lines.iter().enumerate(){
        if line.len()>MAX_LINE_BYTES{return err("INPUT_LIMIT",format!("line {} exceeds line limit",i+1));}
        if line.bytes().any(|b|!(0x20..=0x7e).contains(&b)){return err("LEXICAL_FORBIDDEN",format!("non-printable byte on line {}",i+1));}
        if line.starts_with(' ')||line.ends_with(' ')||line.contains("  "){return err("LEXICAL_FORBIDDEN",format!("noncanonical spacing on line {}",i+1));}
    }
    if lines.first().copied()!=Some("CONTRACTA 2"){return err("GRAMMAR","expected CONTRACTA 2 preamble");}
    if lines.last().copied()!=Some("END CONTRACTA 2"){return err("GRAMMAR","body must end with END CONTRACTA 2");}
    let (ids,p1)=section(&lines,1,"identity")?;
    let (evs,p2)=section(&lines,p1,"evidence")?;
    let (rls,p3)=section(&lines,p2,"rules")?;
    let (loops,p4)=section(&lines,p3,"loop")?;
    let (gs,p5)=section(&lines,p4,"guarantees")?;
    if p5!=lines.len()-1{return err("GRAMMAR_SECTION","sections must be followed by END CONTRACTA 2");}
    if ids.len()+evs.len()+rls.len()+loops.len()+gs.len()>256{return err("INPUT_LIMIT","total clause limit exceeded");}
    if ids.len()!=5{return err("STATIC_VALIDATION","identity requires exactly five clauses");}
    let id=pref(ids[0],"id: ","identity id")?;
    let version=pref(ids[1],"version: ","identity version")?;
    let signer=pref(ids[2],"signer: ","identity signer")?;
    let tier=pref(ids[3],"tier: ","identity tier")?;
    let manifest=pref(ids[4],"manifest: ","identity manifest")?;
    if !ident(id){return err("LEXICAL_IDENTIFIER","invalid contract id");}
    if version!="2"{return err("STATIC_VALIDATION","only protocol version 2 is supported");}
    if !ident(signer){return err("LEXICAL_IDENTIFIER","invalid signer");}
    if !matches!(tier,"L0"|"L1"|"L2"|"L3"|"L4"){return err("STATIC_VALIDATION","tier must be L0 through L4");}
    if !digest(manifest){return err("STATIC_VALIDATION","invalid examination manifest digest");}

    let mut evidence=Vec::new(); let mut fields=BTreeSet::new();
    for line in evs{
        let p:Vec<&str>=line.split(' ').collect();
        if p.len()!=16||p[0]!="field:"||p[2]!="type:"||p[3]!="nat"||p[4]!="unit:"||p[6]!="lower:"||p[8]!="upper:"||p[10]!="source:"||p[12]!="freshness_ms:"||p[14]!="uncertainty:"||p[15]!="exact"{
            return err("GRAMMAR","invalid evidence declaration");
        }
        let (field,unit,source)=(p[1],p[5],p[11]);
        if !ident(field)||!ident(unit)||!ident(source){return err("LEXICAL_IDENTIFIER","invalid evidence identifier");}
        if !fields.insert(field.to_string()){return err("GRAMMAR_DUPLICATE",format!("duplicate evidence field {field}"));}
        for value in [p[7], p[9], p[13]] {
            let digits = value.strip_prefix('-').unwrap_or(value);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
                || (value.starts_with('-') && digits == "0") {
                return err("GRAMMAR","invalid canonical evidence integer");
            }
        }
        if p[7].starts_with('-') || p[9].starts_with('-') { return err("STATIC_VALIDATION", "negative evidence bounds are forbidden"); }
        let lo=uint(p[7],"lower",false)?; let hi=uint(p[9],"upper",false)?; let fresh=uint(p[13],"freshness",false)?;
        if lo>hi{return err("STATIC_VALIDATION",format!("reversed bounds for {field}"));}
        evidence.push(json!({"field_id":field,"quantity_type":"nat","unit":unit,"lower":lo,"upper":hi,"source_id":source,"freshness_ms":fresh,"uncertainty":"exact"}));
    }

    let mut rules=Vec::new(); let mut clause_ids=BTreeSet::new(); let mut default=false;
    for (i,line) in rls.iter().enumerate(){
        if *line=="clause: default verdict: ABSTAIN when: default"{
            if default||i!=rls.len()-1{return err("STATIC_VALIDATION","exactly one default clause must be last");}
            default=true; rules.push(json!({"clause_id":"default","verdict":"ABSTAIN","condition":{"kind":"default"}})); continue;
        }
        if default{return err("STATIC_VALIDATION","default clause must be last");}
        let rest=pref(line,"clause: ","ordinary rule")?;
        let (cid,rest)=rest.split_once(" verdict: ").ok_or_else(||V2Error::new("GRAMMAR_RULE","invalid ordinary rule"))?;
        let (verdict,cond)=rest.split_once(" when: ").ok_or_else(||V2Error::new("GRAMMAR_RULE","invalid ordinary rule"))?;
        if !ident(cid)||cid=="default"||!clause_ids.insert(cid.to_string()){return err("GRAMMAR_DUPLICATE",format!("reserved or duplicate rule id {cid}"));}
        if !matches!(verdict,"PASS"|"FAIL"){return err("GRAMMAR_RULE","invalid ordinary verdict");}
        let tokens:Vec<&str>=cond.split(' ').collect();
        if tokens.len()!=3 || tokens.iter().any(|x|x.is_empty()) {
            return err("GRAMMAR_RULE","invalid ordinary condition");
        }
        let (field,op,value)=(tokens[0],tokens[1],tokens[2]);
        if !matches!(op,"<="|">="|"=="|"<"|">") {
            return err("GRAMMAR_RULE","unsupported comparison operator");
        }
        if !ident(field)||!fields.contains(field){return err("STATIC_VALIDATION",format!("undeclared evidence field {field}"));}
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit())
            || (value.len() > 1 && value.starts_with('0')) {
            return err("GRAMMAR_RULE","invalid canonical rule integer");
        }
        let value=uint(value,"rule value",false)?;
        rules.push(json!({"clause_id":cid,"verdict":verdict,"condition":{"kind":"compare","field_id":field,"operator":op,"value":value}}));
    }
    if !default{return err("STATIC_VALIDATION","mandatory ABSTAIN default is missing");}
    if loops.len()!=1{return err("STATIC_VALIDATION","loop requires exactly one max_steps clause");}
    let max_steps=uint(pref(loops[0],"max_steps: ","max_steps")?,"max_steps",true)?;
    let mut guarantees=Vec::new(); let mut reqs=BTreeSet::new();
    for line in gs{
        if let Some(rest)=line.strip_prefix("requirement: "){
            let (req,m)=rest.split_once(" mandatory: ").ok_or_else(||V2Error::new("GRAMMAR","invalid requirement"))?;
            if !ident(req){return err("LEXICAL_IDENTIFIER","invalid requirement identifier");}
            if !reqs.insert(req.to_string()){return err("GRAMMAR_DUPLICATE",format!("duplicate requirement {req}"));}
            let mandatory=match m{"true"=>true,"false"=>false,_=>return err("GRAMMAR","mandatory must be true or false")};
            guarantees.push(json!({"requirement_id":req,"mandatory":mandatory}));
        }else if let Some(note)=line.strip_prefix("note: "){
            if note.is_empty()||note.len()>80||note.ends_with(' ')||note.contains("  "){return err("STATIC_VALIDATION","invalid note");}
        }else{return err("GRAMMAR","guarantees accept requirement or note clauses only");}
    }
    let mut root=Map::new();
    root.insert("protocol".into(),json!("contracta"));
    root.insert("version".into(),Value::Number(Number::from(2)));
    root.insert("identity".into(),json!({"contract_id":id,"signer_id":signer,"tier":tier,"examination_manifest_digest":manifest}));
    root.insert("evidence".into(),Value::Array(evidence));
    root.insert("rules".into(),Value::Array(rules));
    root.insert("loop".into(),json!({"max_steps":max_steps}));
    root.insert("guarantees".into(),Value::Array(guarantees));
    Ok(Value::Object(root))
}
pub fn canonical_ast_bytes(ast:&Value)->Result<Vec<u8>,V2Error>{
    serde_json::to_vec(ast).map_err(|e|V2Error::new("CANONICALIZATION",e.to_string()))
}


use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const CORE_DOMAIN: &[u8] = b"contracta.v2.core.v1:";
pub const MANIFEST_DOMAIN: &[u8] = b"contracta.v2.manifest.v1:";
pub const CONTRACT_DOMAIN: &[u8] = b"contracta.v2.contract.v1:";
pub const SIGNATURE_DOMAIN: &[u8] = b"contracta.v2.signature.v1:";

const MANIFEST_KEYS: [&str; 7] = [
    "contract_core_digest", "proof_artifact_digest", "reference_data_digest",
    "exam_spec_digest", "mandatory_profile_digest", "generator", "generator_version",
];
const ARTIFACT_KEYS: [&str; 4] = [
    "proof_artifact_digest", "reference_data_digest", "exam_spec_digest",
    "mandatory_profile_digest",
];

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
fn domain_digest(domain: &[u8], bytes: &[u8]) -> String {
    let mut input = Vec::with_capacity(domain.len() + bytes.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(bytes);
    format!("sha256:{}", sha256_hex(&input))
}
fn hex_bytes(s: &str) -> Result<Vec<u8>, V2Error> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return err("TRAILER_ENCODING", "invalid lowercase hexadecimal encoding");
    }
    (0..s.len()).step_by(2).map(|i| {
        u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|_| V2Error::new("TRAILER_ENCODING", "invalid hexadecimal encoding"))
    }).collect()
}
fn contains_number(value: &Value) -> bool {
    match value {
        Value::Number(_) => true,
        Value::Array(items) => items.iter().any(contains_number),
        Value::Object(items) => items.values().any(contains_number),
        _ => false,
    }
}
fn canonical_json(value: &Value) -> Result<Vec<u8>, V2Error> {
    serde_json::to_vec(value).map_err(|e| V2Error::new("CANONICALIZATION", e.to_string()))
}

pub fn core_digest(ast: &Value) -> Result<String, V2Error> {
    let mut core = ast.clone();
    let identity = core.get_mut("identity").and_then(Value::as_object_mut)
        .ok_or_else(|| V2Error::new("CANONICALIZATION", "AST identity object is required"))?;
    if identity.remove("examination_manifest_digest").is_none() {
        return err("CANONICALIZATION", "AST manifest digest field is required");
    }
    Ok(domain_digest(CORE_DOMAIN, &canonical_json(&core)?))
}
pub fn manifest_digest(raw: &[u8]) -> Result<String, V2Error> {
    Ok(domain_digest(MANIFEST_DOMAIN, raw))
}
pub fn contract_digest(ast: &Value) -> Result<String, V2Error> {
    Ok(domain_digest(CONTRACT_DOMAIN, &canonical_json(ast)?))
}


fn duplicate_json_key(raw: &[u8]) -> Option<String> {
    fn ws(raw: &[u8], i: &mut usize) {
        while *i < raw.len() && matches!(raw[*i], b' ' | b'\n' | b'\r' | b'\t') {
            *i += 1;
        }
    }
    fn string_end(raw: &[u8], i: usize) -> Option<usize> {
        if raw.get(i) != Some(&b'"') { return None; }
        let mut j = i + 1;
        while j < raw.len() {
            match raw[j] {
                b'\\' => j += 2,
                b'"' => return Some(j + 1),
                _ => j += 1,
            }
        }
        None
    }
    fn scan_value(raw: &[u8], i: &mut usize, depth: usize) -> Option<String> {
        if depth > 128 { return None; }
        ws(raw, i);
        match *raw.get(*i)? {
            b'{' => {
                *i += 1;
                let mut seen = BTreeSet::new();
                loop {
                    ws(raw, i);
                    if raw.get(*i) == Some(&b'}') { *i += 1; return None; }
                    let end = string_end(raw, *i)?;
                    let key: String = serde_json::from_slice(&raw[*i..end]).ok()?;
                    if !seen.insert(key.clone()) { return Some(key); }
                    *i = end;
                    ws(raw, i);
                    if raw.get(*i) != Some(&b':') { return None; }
                    *i += 1;
                    if let Some(duplicate) = scan_value(raw, i, depth + 1) {
                        return Some(duplicate);
                    }
                    ws(raw, i);
                    match raw.get(*i) {
                        Some(b',') => *i += 1,
                        Some(b'}') => { *i += 1; return None; }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                *i += 1;
                loop {
                    ws(raw, i);
                    if raw.get(*i) == Some(&b']') { *i += 1; return None; }
                    if let Some(duplicate) = scan_value(raw, i, depth + 1) {
                        return Some(duplicate);
                    }
                    ws(raw, i);
                    match raw.get(*i) {
                        Some(b',') => *i += 1,
                        Some(b']') => { *i += 1; return None; }
                        _ => return None,
                    }
                }
            }
            b'"' => {
                *i = string_end(raw, *i)?;
                None
            }
            _ => {
                let start = *i;
                while *i < raw.len()
                    && !matches!(raw[*i], b',' | b']' | b'}' | b' ' | b'\n' | b'\r' | b'\t')
                {
                    *i += 1;
                }
                if *i == start { None } else { None }
            }
        }
    }
    let mut i = 0;
    scan_value(raw, &mut i, 0)
}

pub fn parse_manifest(raw: &[u8]) -> Result<Value, V2Error> {
    if raw.len() > MAX_DOCUMENT_BYTES {
        return err("INPUT_LIMIT", "manifest exceeds document limit");
    }
    if !raw.is_ascii() {
        return err("LEXICAL_ASCII", "manifest must be ASCII");
    }
    // Detect duplicate object members at every depth without matching key-like text inside strings.
    if let Some(key) = duplicate_json_key(raw) {
        return err("GRAMMAR_DUPLICATE", format!("duplicate manifest key {key}"));
    }
    let value: Value = serde_json::from_slice(raw)
        .map_err(|e| V2Error::new("GRAMMAR", format!("invalid manifest JSON: {e}")))?;
    let object = value.as_object()
        .ok_or_else(|| V2Error::new("STATIC_VALIDATION", "manifest must be an object"))?;
    if object.len() != MANIFEST_KEYS.len()
        || MANIFEST_KEYS.iter().any(|key| !object.contains_key(*key)) {
        return err("STATIC_VALIDATION", "manifest must contain exactly seven specified keys");
    }
    if contains_number(&value) {
        return err("LEXICAL_FORBIDDEN", "numeric JSON values are not permitted in the manifest");
    }
    for key in MANIFEST_KEYS.iter().filter(|key| **key != "generator" && **key != "generator_version") {
        let field = object.get(*key).and_then(Value::as_str)
            .ok_or_else(|| V2Error::new("STATIC_VALIDATION", format!("manifest field {key} must be a string")))?;
        if !digest(field) {
            return err("STATIC_VALIDATION", format!("invalid digest in manifest field {key}"));
        }
    }
    let generator = object.get("generator").and_then(Value::as_str)
        .ok_or_else(|| V2Error::new("STATIC_VALIDATION", "generator must be a string"))?;
    if !ident(generator) {
        return err("LEXICAL_IDENTIFIER", "invalid generator identifier");
    }
    let version = object.get("generator_version").and_then(Value::as_str)
        .ok_or_else(|| V2Error::new("STATIC_VALIDATION", "generator_version must be a string"))?;
    let vb = version.as_bytes();
    if vb.is_empty() || vb.len() > 32 || !vb[0].is_ascii_alphanumeric()
        || !vb.iter().all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-')) {
        return err("STATIC_VALIDATION", "generator_version must be a short ASCII version token");
    }
    if canonical_json(&value)? != raw {
        return err("CANONICALIZATION", "manifest is not canonical JSON");
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedContract {
    canonical_ast: Vec<u8>,
    pub digest: String,
    pub signer_id: String,
    pub fingerprint: String,
    pub manifest_digest: String,
}
impl VerifiedContract {
    /// Returns a newly parsed AST; callers cannot mutate the verifier-owned bytes.
    pub fn ast(&self) -> Result<Value, V2Error> {
        serde_json::from_slice(&self.canonical_ast)
            .map_err(|e| V2Error::new("CANONICALIZATION", e.to_string()))
    }
    pub fn canonical_bytes(&self) -> &[u8] { &self.canonical_ast }
}

fn parse_trailer<'a>(lines: &[&'a str]) -> Result<(&'a str, &'a str, &'a str, &'a str), V2Error> {
    if lines.len() != 4 { return err("TRAILER_SHAPE", "exactly four trailer lines are required"); }
    let hash = lines[0].strip_prefix("hash: ")
        .ok_or_else(|| V2Error::new("TRAILER_SHAPE", "expected hash trailer"))?;
    let signature = lines[1].strip_prefix("sig: ed25519:")
        .ok_or_else(|| V2Error::new("TRAILER_SHAPE", "expected signature trailer"))?;
    let public_key = lines[2].strip_prefix("pub: ed25519:")
        .ok_or_else(|| V2Error::new("TRAILER_SHAPE", "expected public key trailer"))?;
    let fingerprint = lines[3].strip_prefix("key: sha256:")
        .ok_or_else(|| V2Error::new("TRAILER_SHAPE", "expected fingerprint trailer"))?;
    if !digest(hash) || signature.len() != 128 || public_key.len() != 64 || fingerprint.len() != 64
        || !signature.bytes().chain(public_key.bytes()).chain(fingerprint.bytes())
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return err("TRAILER_ENCODING", "invalid digest, signature, public key, or fingerprint encoding");
    }
    Ok((hash, signature, public_key, fingerprint))
}

/// Verify the signed source against a separately provisioned SHA-256 key fingerprint.
/// The embedded public key is never accepted as its own trust anchor.
pub fn verify_signed_contract(
    source: &[u8],
    manifest_bytes: &[u8],
    trusted_fingerprint: &str,
    artifacts: Option<&BTreeMap<String, Vec<u8>>>,
) -> Result<VerifiedContract, V2Error> {
    if source.len() > MAX_DOCUMENT_BYTES {
        return err("INPUT_LIMIT", "document exceeds 65536 bytes");
    }
    if !source.is_ascii() { return err("LEXICAL_ASCII", "source must contain ASCII bytes only"); }
    let text = std::str::from_utf8(source)
        .map_err(|_| V2Error::new("LEXICAL_ASCII", "source must be ASCII"))?;
    if text.contains('\r') { return err("LINE_ENDING", "only LF line endings are permitted"); }
    if !text.ends_with('\n') { return err("GRAMMAR", "document must end with one LF"); }
    let lines: Vec<&str> = text[..text.len()-1].split('\n').collect();
    if lines.iter().any(|line| line.is_empty()) { return err("GRAMMAR", "blank lines are forbidden"); }
    for (i, line) in lines.iter().enumerate() {
        if line.len() > MAX_LINE_BYTES { return err("INPUT_LIMIT", format!("line {} exceeds line limit", i+1)); }
        if line.starts_with(' ') || line.ends_with(' ') || line.contains("  ")
            || line.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
            return err("LEXICAL_FORBIDDEN", format!("noncanonical text on line {}", i+1));
        }
    }
    let end_positions: Vec<usize> = lines.iter().enumerate()
        .filter_map(|(i, line)| if *line == "END CONTRACTA 2" { Some(i) } else { None }).collect();
    if end_positions.len() != 1 || end_positions[0] + 5 != lines.len() {
        return err("TRAILER_SHAPE", "end marker must be followed by exactly four trailer lines");
    }
    if !trusted_fingerprint.starts_with("sha256:") || !digest(trusted_fingerprint) {
        return err("FINGERPRINT_MISMATCH", "independently provisioned SHA-256 trust pin required");
    }
    let end = end_positions[0];
    let body = format!("{}\n", lines[..=end].join("\n"));
    let ast = parse_contract_body(body.as_bytes())?;
    let manifest = parse_manifest(manifest_bytes)?;
    let actual_manifest = manifest_digest(manifest_bytes)?;
    if ast["identity"]["examination_manifest_digest"].as_str() != Some(actual_manifest.as_str()) {
        return err("DIGEST_MISMATCH", "contract does not bind supplied manifest");
    }
    let actual_core = core_digest(&ast)?;
    if manifest["contract_core_digest"].as_str() != Some(actual_core.as_str()) {
        return err("DIGEST_MISMATCH", "manifest core digest does not match AST");
    }
    if let Some(bundle) = artifacts {
        if bundle.len() != ARTIFACT_KEYS.len() || ARTIFACT_KEYS.iter().any(|key| !bundle.contains_key(*key)) {
            return err("STATIC_VALIDATION", "all four manifest artifacts must be supplied together");
        }
        for key in ARTIFACT_KEYS {
            let expected = manifest[key].as_str().expect("validated manifest digest");
            let actual = format!("sha256:{}", sha256_hex(&bundle[key]));
            if actual != expected {
                return err("DIGEST_MISMATCH", format!("manifest artifact mismatch: {key}"));
            }
        }
    }
    let (hash, signature_hex, public_hex, fingerprint_hex) = parse_trailer(&lines[end+1..])?;
    let actual_contract = contract_digest(&ast)?;
    if hash != actual_contract {
        return err("DIGEST_MISMATCH", "contract digest does not match canonical AST");
    }
    let public_vec = hex_bytes(public_hex)?;
    let public: [u8; 32] = public_vec.try_into()
        .map_err(|_| V2Error::new("TRAILER_ENCODING", "Ed25519 public key must be 32 bytes"))?;
    let actual_fingerprint = sha256_hex(&public);
    if fingerprint_hex != actual_fingerprint
        || trusted_fingerprint.strip_prefix("sha256:") != Some(actual_fingerprint.as_str()) {
        return err("FINGERPRINT_MISMATCH", "public key does not match embedded and external fingerprints");
    }
    let signature_vec = hex_bytes(signature_hex)?;
    let signature_bytes: [u8; 64] = signature_vec.try_into()
        .map_err(|_| V2Error::new("TRAILER_ENCODING", "Ed25519 signature must be 64 bytes"))?;
    let key = VerifyingKey::from_bytes(&public)
        .map_err(|_| V2Error::new("TRAILER_ENCODING", "invalid Ed25519 public key"))?;
    let signature = Signature::from_bytes(&signature_bytes);
    let signer = ast["identity"]["signer_id"].as_str()
        .ok_or_else(|| V2Error::new("STATIC_VALIDATION", "signer identity missing"))?;
    let mut message = Vec::new();
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(actual_contract.strip_prefix("sha256:").unwrap_or("").as_bytes());
    message.push(b'\n');
    message.extend_from_slice(signer.as_bytes());
    key.verify(&message, &signature)
        .map_err(|_| V2Error::new("SIGNATURE_INVALID", "Ed25519 signature verification failed"))?;
    Ok(VerifiedContract {
        canonical_ast: canonical_json(&ast)?,
        digest: actual_contract,
        signer_id: signer.to_string(),
        fingerprint: format!("sha256:{actual_fingerprint}"),
        manifest_digest: actual_manifest,
    })
}
