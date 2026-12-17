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
