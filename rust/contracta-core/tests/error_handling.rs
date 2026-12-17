use contracta_core::{evaluate, parse_contract, ContractaError, EvidenceAssessment, PredicateResult, Verdict};
use serde_json::json;

fn contract(pred: serde_json::Value, on_fail: Option<&str>) -> Vec<u8> {
    let mut rule = json!({"name":"r1","pred":pred});
    if let Some(action) = on_fail { rule["on_fail"] = json!(action); }
    json!({"id":"test","version":1,"rules":[rule]}).to_string().into_bytes()
}

#[test]
fn true_predicate_passes() {
    let c = parse_contract(&contract(json!({"kind":"true_pred"}), None)).unwrap();
    let out = evaluate(&c, EvidenceAssessment::from_independent_verification(true, true)).unwrap();
    assert_eq!(out.verdict, Verdict::Pass);
    assert!(!out.short_circuited);
}

#[test]
fn false_predicate_cannot_pass() {
    let c = parse_contract(&contract(json!({"kind":"within_envelope","actual":11,"low":0,"high":10}), Some("FAIL"))).unwrap();
    let out = evaluate(&c, EvidenceAssessment::from_independent_verification(true, true)).unwrap();
    assert_eq!(out.verdict, Verdict::Fail);
    assert_eq!(out.rule_outcomes[0].predicate, PredicateResult::False);
}

#[test]
fn trusted_preflight_short_circuits_before_rules() {
    let c = parse_contract(&contract(json!({"kind":"true_pred"}), None)).unwrap();
    let invalid = evaluate(&c, EvidenceAssessment::from_independent_verification(false, true)).unwrap();
    assert_eq!(invalid.verdict, Verdict::InvalidEvidence);
    assert!(invalid.short_circuited);
    assert!(invalid.rule_outcomes.is_empty());

    let outside = evaluate(&c, EvidenceAssessment::from_independent_verification(true, false)).unwrap();
    assert_eq!(outside.verdict, Verdict::OutOfEnvelope);
    assert!(outside.short_circuited);
}

#[test]
fn exact_large_integer_contraction_does_not_overflow() {
    let pred = json!({"kind":"contraction_bound",
        "prev_norm":340282366920938463463374607431768211455u128,
        "curr_norm":170141183460469231731687303715884105727u128,
        "ratio_num":1,"ratio_den":2});
    let c = parse_contract(&contract(pred, None)).unwrap();
    let out = evaluate(&c, EvidenceAssessment::from_independent_verification(true, true)).unwrap();
    assert_eq!(out.verdict, Verdict::Pass);
}

#[test]
fn duplicate_keys_are_rejected_even_in_metadata() {
    let bytes = br#"{"id":"x","version":1,"rules":[{"name":"r","pred":{"kind":"true_pred"}}],"metadata":{"a":1,"a":2}}"#;
    assert!(matches!(parse_contract(bytes), Err(ContractaError::Parse { .. })));
}

#[test]
fn pass_failure_action_is_rejected_at_parse_boundary() {
    let bytes = contract(json!({"kind":"true_pred"}), Some("PASS"));
    assert!(parse_contract(&bytes).is_err());
}

#[test]
fn reversed_envelope_is_a_static_error() {
    let bytes = contract(json!({"kind":"within_envelope","actual":5,"low":9,"high":2}), None);
    assert!(matches!(parse_contract(&bytes), Err(ContractaError::InvalidEnvelopeBounds { .. })));
}
