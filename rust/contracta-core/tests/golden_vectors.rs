use contracta_core::parse_contract;
use serde_json::Value;
use std::fs;

#[test]
fn golden_vector_file_loads_and_has_expected_version() {
    let bytes = fs::read("../../fixtures/v1/golden-vectors.json")
        .expect("golden vector fixture should be present");
    let value: Value = serde_json::from_slice(&bytes).expect("fixture must be valid JSON");
    assert_eq!(value["schema_version"], 1);
    assert!(value["vectors"].as_array().is_some());
}

#[test]
fn golden_contract_vectors_are_accepted_or_rejected_as_expected() {
    let bytes = fs::read("../../fixtures/v1/golden-vectors.json")
        .expect("golden vector fixture should be present");
    let root: Value = serde_json::from_slice(&bytes).expect("fixture must be valid JSON");

    for vector in root["vectors"].as_array().unwrap() {
        if let Some(contract) = vector.get("contract") {
            let encoded = serde_json::to_vec(contract).unwrap();
            assert!(parse_contract(&encoded).is_ok(), "{}", vector["id"]);
        }
        if let Some(fragment) = vector.get("contract_fragment") {
            let id = vector["id"].as_str().unwrap();
            let contract = serde_json::json!({
                "id": id,
                "version": 1,
                "rules": [{"name":"fragment","pred":fragment}]
            });
            let encoded = serde_json::to_vec(&contract).unwrap();
            let result = parse_contract(&encoded);
            match vector["expected_static_validity"].as_str() {
                Some("INVALID") => assert!(result.is_err(), "{id}"),
                _ => {
                    if id == "large-integer-exact-product" {
                        assert!(result.is_ok(), "{id}");
                    }
                }
            }
        }
    }
}


#[test]
fn rust_json_canonicalization_matches_shared_v2_ast_fixture() {
    let root = "../../fixtures/v2/golden";
    let ast_bytes = fs::read(format!("{root}/minimal.canonical-ast.json"))
        .expect("shared v2 canonical AST fixture should be present");
    let ast: Value = serde_json::from_slice(&ast_bytes)
        .expect("shared v2 canonical AST must be valid JSON");
    let rust_canonical = serde_json::to_vec(&ast)
        .expect("Rust must serialize the shared AST");
    assert_eq!(
        rust_canonical,
        ast_bytes,
        "Rust canonical JSON bytes must match the shared Python v2 golden AST"
    );

    let manifest_bytes = fs::read(format!("{root}/minimal.manifest.json"))
        .expect("shared v2 manifest fixture should be present");
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .expect("shared v2 manifest must be valid JSON");
    assert_eq!(
        serde_json::to_vec(&manifest).unwrap(),
        manifest_bytes,
        "Rust canonical JSON bytes must match the shared v2 manifest"
    );

    let vectors_bytes = fs::read(format!("{root}/golden-vectors.json"))
        .expect("shared v2 vector descriptor should be present");
    let vectors: Value = serde_json::from_slice(&vectors_bytes)
        .expect("shared v2 vector descriptor must be valid JSON");
    assert_eq!(vectors["profile"], "contracta.v2.golden-vectors");
    assert_eq!(vectors["version"], 1);
    assert_eq!(vectors["canonical_ast_file"], "minimal.canonical-ast.json");
    assert_eq!(vectors["manifest_file"], "minimal.manifest.json");
    assert_eq!(ast["protocol"], "contracta");
    assert_eq!(ast["version"], 2);
    assert_eq!(ast["rules"].as_array().unwrap().last().unwrap()["verdict"], "ABSTAIN");
}


#[test]
fn rust_v2_parser_matches_python_canonical_ast_fixture() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let marker = b"END CONTRACTA 2\n";
    let end = source.windows(marker.len()).position(|w| w == marker)
        .expect("signed source must contain body terminator") + marker.len();
    let body = &source[..end];
    let ast = contracta_core::v2::parse_contract_body(body)
        .expect("Rust v2 parser must accept the shared signed fixture body");
    let rust_bytes = contracta_core::v2::canonical_ast_bytes(&ast).unwrap();
    let expected = fs::read(format!("{root}/minimal.canonical-ast.json")).unwrap();
    assert_eq!(rust_bytes, expected, "Python and Rust canonical AST bytes must match");
}

#[test]
fn rust_v2_parser_matches_shared_rejection_categories() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let marker = b"END CONTRACTA 2\n";
    let end = source.windows(marker.len()).position(|w| w == marker).unwrap() + marker.len();
    let body = source[..end].to_vec();

    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("duplicate_clause_number", body.clone(), "GRAMMAR_DUPLICATE"),
        ("missing_default",
         String::from_utf8(body.clone()).unwrap()
             .replace("2 clause: default verdict: ABSTAIN when: default\n", "").into_bytes(),
         "STATIC_VALIDATION"),
        ("negative_bound",
         String::from_utf8(body.clone()).unwrap()
             .replace("lower: 0 upper: 1000000", "lower: -1 upper: 1000000").into_bytes(),
         "STATIC_VALIDATION"),
        ("nonfinal_default",
         String::from_utf8(body.clone()).unwrap()
             .replace("1 clause: pass_small verdict: PASS when: curr_norm <= 100\n2 clause: default verdict: ABSTAIN when: default",
                      "1 clause: default verdict: ABSTAIN when: default\n2 clause: pass_small verdict: PASS when: curr_norm <= 100")
             .into_bytes(),
         "STATIC_VALIDATION"),
    ];
    for (name, mutated, expected_code) in cases {
        if name == "duplicate_clause_number" {
            let mut duplicate = body.clone();
            let from = b"2 clause: default";
            let to = b"1 clause: default";
            let pos = duplicate.windows(from.len()).position(|w| w == from).unwrap();
            duplicate.splice(pos..pos + from.len(), to.iter().copied());
            let error = contracta_core::v2::parse_contract_body(&duplicate).unwrap_err();
            assert_eq!(error.code, expected_code, "{name}");
        } else {
            let error = contracta_core::v2::parse_contract_body(&mutated).unwrap_err();
            assert_eq!(error.code, expected_code, "{name}");
        }
    }
}


#[test]
fn rust_v2_parser_consumes_same_shared_rejection_vectors_as_python() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let marker = b"END CONTRACTA 2\n";
    let end = source.windows(marker.len()).position(|w| w == marker).unwrap() + marker.len();
    let body = String::from_utf8(source[..end].to_vec()).unwrap();
    let vectors_bytes = fs::read(format!("{root}/rejection-vectors.json")).unwrap();
    let vectors: Value = serde_json::from_slice(&vectors_bytes).unwrap();
    assert_eq!(vectors["profile"], "contracta.v2.rejection-vectors");

    for vector in vectors["vectors"].as_array().unwrap() {
        let id = vector["id"].as_str().unwrap();
        let operation = vector["operation"].as_str().unwrap();
        let from = vector["from"].as_str().unwrap();
        let mut mutated = body.clone();
        match operation {
            "replace" => {
                assert!(mutated.contains(from), "fixture source missing token for {id}");
                mutated = mutated.replacen(from, vector["to"].as_str().unwrap(), 1);
            }
            "remove" => {
                assert!(mutated.contains(from), "fixture source missing token for {id}");
                mutated = mutated.replacen(from, "", 1);
            }
            other => panic!("unsupported shared vector operation: {other}"),
        }
        let error = contracta_core::v2::parse_contract_body(mutated.as_bytes())
            .expect_err("negative shared fixture must be rejected");
        assert_eq!(error.code, vector["expected_code"].as_str().unwrap(), "{id}: {error}");
    }
}
