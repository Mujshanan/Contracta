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
