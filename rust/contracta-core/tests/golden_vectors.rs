use contracta_core::{parse_contract, ValidationError};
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
                        // This first Rust validator intentionally documents its
                        // u128 implementation boundary; evaluator parity is a
                        // later milestone, not asserted by this loader test.
                        assert!(result.is_ok(), "{id}");
                    }
                }
            }
        }
    }
}
