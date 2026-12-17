//! Contracta v2 Text Grammar v1 parser primitives.
//! This module intentionally parses source bytes into an owned canonical AST;
//! callers must not construct a trusted AST and bypass this boundary.

use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_DOCUMENT_BYTES: usize = 65_536;
pub const MAX_LINE_BYTES: usize = 384;
pub const MAX_CLAUSES_TOTAL: usize = 256;
pub const MAX_CLAUSES_PER_SECTION: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Error {
    pub code: &'static str,
    pub message: String,
}
impl V2Error {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}
type Result<T> = std::result::Result<T, V2Error>;

fn obj(entries: impl IntoIterator<Item = (String, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in entries { m.insert(k, v); }
    Value::Object(m)
}
fn s(v: &str) -> Value { Value::String(v.to_owned()) }
fn n(v: u64) -> Value { Value::Number(Number::from(v)) }
fn ident(v: &str) -> bool {
    let b = v.as_bytes();
    !b.is_empty() && b.len() <= 64 && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}
fn uint(v: &str, field: &str, positive: bool) -> Result<u64> {
    if v.is_empty() || (v.len() > 1 && v.starts_with('0'))
        || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(V2Error::new("LEXICAL_FORBIDDEN", format!("{field} must be canonical unsigned decimal")));
    }
    let value = v.parse::<u64>().map_err(|_| V2Error::new("STATIC_VALIDATION", format!("{field} out of range")))?;
    if value > i64::MAX as u64 || (positive && value == 0) {
        return Err(V2Error::new("STATIC_VALIDATION", format!("{field} out of range")));
    }
    Ok(value)
}
fn field<'a>(line: &'a str, prefix: &str) -> Result<&'a str> {
    line.strip_prefix(prefix).ok_or_else(|| V2Error::new("GRAMMAR", format!("expected {prefix}")))
}
fn section(lines: &[&str], pos: &mut usize, name: &str) -> Result<Vec<String>> {
    if lines.get(*pos) != Some(&format!("[{name}]").as_str()) {
        return Err(V2Error::new("GRAMMAR_SECTION", format!("expected [{name}]")));
    }
    *pos += 1;
    let seal = format!("-- end {name} --");
    let mut out = Vec::new();
    while let Some(line) = lines.get(*pos) {
        if *line == seal { break; }
        let (num, body) = line.split_once(' ').ok_or_else(|| V2Error::new("GRAMMAR", "invalid clause syntax"))?;
        let expected = (out.len() + 1).to_string();
        if num != expected { return Err(V2Error::new("GRAMMAR_SEQUENCE", "nonsequential clause number")); }
        if body.is_empty() { return Err(V2Error::new("GRAMMAR", "empty clause")); }
        out.push(body.to_owned());
        if out.len() > MAX_CLAUSES_PER_SECTION {
            return Err(V2Error::new("INPUT_LIMIT", "section clause limit exceeded"));
        }
        *pos += 1;
    }
    if lines.get(*pos) != Some(&seal.as_str()) || out.is_empty() {
        return Err(V2Error::new("GRAMMAR_SECTION", format!("missing seal or empty section {name}")));
    }
    *pos += 1;
    Ok(out)
}
fn digest(v: &str) -> bool {
    v.strip_prefix("sha256:").map(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).unwrap_or(false)
}
fn canonical(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("JSON Value serialization is infallible")
}
fn sha(domain: &[u8], bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(bytes);
    format!("sha256:{:x}", h.finalize())
}

pub fn parse_contract_body(raw: &[u8]) -> Result<Value> {
    if raw.len() > MAX_DOCUMENT_BYTES { return Err(V2Error::new("INPUT_LIMIT", "document exceeds 65536 bytes")); }
    if raw.contains(&b'\r') { return Err(V2Error::new("LINE_ENDING", "only LF line endings are permitted")); }
    if !raw.is_ascii() { return Err(V2Error::new("LEXICAL_ASCII", "source must be ASCII")); }
    if !raw.ends_with(b"\n") { return Err(V2Error::new("GRAMMAR", "body must end with one LF")); }
    let text = std::str::from_utf8(raw).map_err(|_| V2Error::new("LEXICAL_ASCII", "source must be ASCII"))?;
    let lines: Vec<&str> = text[..text.len()-1].split('\n').collect();
    if lines.iter().any(|l| l.is_empty()) { return Err(V2Error::new("GRAMMAR", "blank lines are forbidden")); }
    for (i, line) in lines.iter().enumerate() {
        if line.len() > MAX_LINE_BYTES { return Err(V2Error::new("INPUT_LIMIT", format!("line {} exceeds limit", i+1))); }
        if line.bytes().any(|b| !(0x20..=0x7e).contains(&b)) || line.starts_with(' ') || line.ends_with(' ') || line.contains("  ") {
            return Err(V2Error::new("LEXICAL_FORBIDDEN", format!("noncanonical line {}", i+1)));
        }
    }
    if lines.first() != Some(&"CONTRACTA 2") { return Err(V2Error::new("GRAMMAR", "expected CONTRACTA 2")); }
    let mut p = 1;
    let ids = section(&lines, &mut p, "identity")?;
    let evs = section(&lines, &mut p, "evidence")?;
    let rls = section(&lines, &mut p, "rules")?;
    let loops = section(&lines, &mut p, "loop")?;
    let gs = section(&lines, &mut p, "guarantees")?;
    if lines.get(p) != Some(&"END CONTRACTA 2") || p + 1 != lines.len() {
        return Err(V2Error::new("GRAMMAR_SECTION", "sections must be followed by end marker"));
    }
    if ids.len()+evs.len()+rls.len()+loops.len()+gs.len() > MAX_CLAUSES_TOTAL {
        return Err(V2Error::new("INPUT_LIMIT", "total clause limit exceeded"));
    }
    if ids.len() != 5 { return Err(V2Error::new("STATIC_VALIDATION", "identity requires five clauses")); }
    let keys = ["id: ", "version: ", "signer: ", "tier: ", "manifest: "];
    let mut iv = Vec::new();
    for (line, key) in ids.iter().zip(keys) { iv.push(field(line, key)?); }
    if !ident(iv[0]) || !ident(iv[2]) { return Err(V2Error::new("LEXICAL_IDENTIFIER", "invalid identity identifier")); }
    if iv[1] != "2" || !matches!(iv[3], "L0"|"L1"|"L2"|"L3"|"L4") || !digest(iv[4]) {
        return Err(V2Error::new("STATIC_VALIDATION", "invalid identity value"));
    }

    let mut evidence = Vec::new();
    let mut evidence_ids = BTreeSet::new();
    for line in evs {
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len()!=16 || parts[0]!="field:" || parts[2]!="type:" || parts[3]!="nat" || parts[4]!="unit:" ||
           parts[6]!="lower:" || parts[8]!="upper:" || parts[10]!="source:" || parts[12]!="freshness_ms:" || parts[14]!="uncertainty:" || parts[15]!="exact" {
            return Err(V2Error::new("GRAMMAR", "invalid evidence declaration"));
        }
        let (id, unit, source)=(parts[1],parts[5],parts[11]);
        if !ident(id)||!ident(unit)||!ident(source) { return Err(V2Error::new("LEXICAL_IDENTIFIER","invalid evidence identifier")); }
        if !evidence_ids.insert(id.to_owned()) { return Err(V2Error::new("GRAMMAR_DUPLICATE","duplicate evidence field")); }
        let lo=uint(parts[7],"lower",false)?; let hi=uint(parts[9],"upper",false)?; let fresh=uint(parts[13],"freshness",false)?;
        if lo>hi { return Err(V2Error::new("STATIC_VALIDATION","reversed evidence bounds")); }
        evidence.push(obj([
            ("field_id".into(),s(id)),("quantity_type".into(),s("nat")),("unit".into(),s(unit)),
            ("lower".into(),n(lo)),("upper".into(),n(hi)),("source_id".into(),s(source)),
            ("freshness_ms".into(),n(fresh)),("uncertainty".into(),s("exact"))
        ]));
    }

    let mut rules=Vec::new(); let mut clause_ids=BTreeSet::new(); let mut default=false;
    for (i,line) in rls.iter().enumerate() {
        if *line=="clause: default verdict: ABSTAIN when: default" {
            if default || i+1!=rls.len() { return Err(V2Error::new("STATIC_VALIDATION","default must occur once and last")); }
            default=true;
            rules.push(obj([("clause_id".into(),s("default")),("verdict".into(),s("ABSTAIN")),("condition".into(),obj([("kind".into(),s("default"))]))]));
            continue;
        }
        let parts:Vec<&str>=line.split(' ').collect();
        if parts.len()!=8 || parts[0]!="clause:" || parts[2]!="verdict:" || parts[4]!="when:" {
            return Err(V2Error::new("GRAMMAR_RULE","invalid ordinary rule"));
        }
        let (id,verdict,field_id,op)=(parts[1],parts[3],parts[5],parts[6]);
        if !ident(id)||!matches!(verdict,"PASS"|"FAIL")||!matches!(op,"<"|"<="|"=="|">="|">") {
            return Err(V2Error::new("GRAMMAR_RULE","invalid rule token"));
        }
        if id=="default"||!clause_ids.insert(id.to_owned()) { return Err(V2Error::new("GRAMMAR_DUPLICATE","reserved or duplicate clause id")); }
        if !evidence_ids.contains(field_id) { return Err(V2Error::new("STATIC_VALIDATION","undeclared evidence field")); }
        let value=uint(parts[7],"rule value",false)?;
        rules.push(obj([("clause_id".into(),s(id)),("verdict".into(),s(verdict)),("condition".into(),obj([
            ("kind".into(),s("compare")),("field_id".into(),s(field_id)),("operator".into(),s(op)),("value".into(),n(value))
        ]))]));
    }
    if !default { return Err(V2Error::new("STATIC_VALIDATION","mandatory ABSTAIN default missing")); }
    if loops.len()!=1 { return Err(V2Error::new("STATIC_VALIDATION","loop requires one clause")); }
    let max_steps=uint(field(&loops[0],"max_steps: ")?, "max_steps", true)?;
    let mut guarantees=Vec::new(); let mut req_ids=BTreeSet::new();
    for line in gs {
        let parts:Vec<&str>=line.split(' ').collect();
        if parts.len()==4 && parts[0]=="requirement:" && parts[2]=="mandatory:" && matches!(parts[3],"true"|"false") {
            if !ident(parts[1]) { return Err(V2Error::new("LEXICAL_IDENTIFIER","invalid requirement id")); }
            if !req_ids.insert(parts[1].to_owned()) { return Err(V2Error::new("GRAMMAR_DUPLICATE","duplicate requirement")); }
            guarantees.push(obj([("requirement_id".into(),s(parts[1])),("mandatory".into(),Value::Bool(parts[3]=="true"))]));
        } else if line.starts_with("note: ") {
            return Err(V2Error::new("STATIC_VALIDATION","notes are disabled in signed grammar v1; place annotations in a separate artifact"));
        } else { return Err(V2Error::new("GRAMMAR","invalid guarantee clause")); }
    }
    Ok(obj([
        ("protocol".into(),s("contracta")),("version".into(),n(2)),
        ("identity".into(),obj([("contract_id".into(),s(iv[0])),("signer_id".into(),s(iv[2])),("tier".into(),s(iv[3])),("examination_manifest_digest".into(),s(iv[4]))])),
        ("evidence".into(),Value::Array(evidence)),("rules".into(),Value::Array(rules)),
        ("loop".into(),obj([("max_steps".into(),n(max_steps))])),
        ("guarantees".into(),Value::Array(guarantees))
    ]))
}

pub fn canonical_ast_bytes(ast: &Value) -> Vec<u8> { canonical(ast) }
pub fn core_digest(ast: &Value) -> Result<String> {
    let mut core=ast.clone();
    let identity=core.get_mut("identity").and_then(Value::as_object_mut)
        .ok_or_else(||V2Error::new("CANONICALIZATION","AST identity missing"))?;
    identity.remove("examination_manifest_digest");
    Ok(sha(b"contracta.v2.core.v1:",&canonical(&core)))
}
pub fn contract_digest(ast: &Value) -> String {
    sha(b"contracta.v2.contract.v1:",&canonical(ast))
}
