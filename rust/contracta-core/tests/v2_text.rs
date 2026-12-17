use contracta_core::v2_text::{canonical_ast_bytes, contract_digest, core_digest, parse_contract_body};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf { PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..") }

#[test]
fn v2_parser_matches_python_canonical_ast_golden() {
    let source=fs::read(root().join("fixtures/v2/golden/minimal.contracta")).unwrap();
    let end=b"END CONTRACTA 2\n";
    let at=source.windows(end.len()).position(|w|w==end).unwrap()+end.len();
    let ast=parse_contract_body(&source[..at]).unwrap();
    let actual=canonical_ast_bytes(&ast);
    let expected=fs::read(root().join("fixtures/v2/golden/minimal.canonical-ast.json")).unwrap();
    assert_eq!(actual,expected);
    let vectors:Value=serde_json::from_slice(&fs::read(root().join("fixtures/v2/golden/golden-vectors.json")).unwrap()).unwrap();
    assert_eq!(contract_digest(&ast),vectors["contract_digest"].as_str().unwrap());
    assert_eq!(core_digest(&ast).unwrap(),vectors["contract_core_digest"].as_str().unwrap());
}

#[test]
fn rejects_notes_because_they_are_not_yet_bound_by_semantic_digest() {
    let source=fs::read(root().join("fixtures/v2/golden/minimal.contracta")).unwrap();
    let end=b"END CONTRACTA 2\n";
    let at=source.windows(end.len()).position(|w|w==end).unwrap()+end.len();
    let mut body=source[..at].to_vec();
    let text=String::from_utf8(body).unwrap().replace("-- end guarantees --","2 note: not signed\n-- end guarantees --");
    let body=text.into_bytes();
    let err=parse_contract_body(&body).unwrap_err();
    assert_eq!(err.code,"STATIC_VALIDATION");
}

#[test]
fn parser_rejections_match_python_protocol_categories() {
    let source=fs::read(root().join("fixtures/v2/golden/minimal.contracta")).unwrap();
    let end=b"END CONTRACTA 2\n";
    let at=source.windows(end.len()).position(|w|w==end).unwrap()+end.len();
    let body=std::str::from_utf8(&source[..at]).unwrap();
    let cases:Vec<(Vec<u8>,&str)>=vec![
        (body.replace('\n',"\r\n").into_bytes(),"LINE_ENDING"),
        (body.replace("curr_norm <= 100","missing <= 100").into_bytes(),"STATIC_VALIDATION"),
        (body.replace("lower: 0 upper: 1000000","lower: 9 upper: 2").into_bytes(),"STATIC_VALIDATION"),
        (body.replace("2 clause: default verdict: ABSTAIN when: default\n","").into_bytes(),"STATIC_VALIDATION"),
    ];
    for (mutated,expected) in cases {
        assert_eq!(parse_contract_body(&mutated).unwrap_err().code,expected);
    }
}
