//! Contracta Core v1: bounded AST parsing and static validation.
//!
//! This crate deliberately does not evaluate predicates yet. The next layer
//! will consume only values that pass this module's validation boundary.

use serde::Deserialize;
use std::collections::HashSet;
use thiserror::Error;

pub const CORE_VERSION: u64 = 1;
pub const MAX_RULES: usize = 256;
pub const MAX_PREDICATE_DEPTH: usize = 32;
pub const MAX_PREDICATE_NODES: usize = 4096;
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub id: String,
    pub version: u64,
    pub rules: Vec<GateRule>,
    #[serde(default)]
    pub metadata: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateRule {
    pub name: String,
    pub pred: Predicate,
    #[serde(default)]
    pub on_fail: Option<VerdictAction>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Predicate {
    TruePred,
    WithinEnvelope {
        actual: serde_json::Number,
        low: serde_json::Number,
        high: serde_json::Number,
    },
    ContractionBound {
        prev_norm: serde_json::Number,
        curr_norm: serde_json::Number,
        ratio_num: serde_json::Number,
        ratio_den: serde_json::Number,
    },
    HashMatch { expected: String, actual: String },
    And { left: Box<Predicate>, right: Box<Predicate> },
    Or { left: Box<Predicate>, right: Box<Predicate> },
    Not { inner: Box<Predicate> },
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictAction {
    Fail,
    Abstain,
    OutOfEnvelope,
    InvalidEvidence,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub well_formed: bool,
    pub in_envelope: bool,
    pub upstream_hashes: Vec<String>,
    pub payload_digest: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("document exceeds the {MAX_DOCUMENT_BYTES}-byte limit")]
    DocumentTooLarge,
    #[error("invalid JSON or wire shape: {0}")]
    Deserialize(String),
    #[error("contract id must not be empty")]
    EmptyContractId,
    #[error("unsupported Contracta Core version: {0}")]
    UnsupportedVersion(u64),
    #[error("contract must contain between 1 and {MAX_RULES} rules")]
    RuleCount,
    #[error("rule names must be non-empty and unique")]
    RuleNames,
    #[error("on_fail must not be PASS")]
    InvalidFailureAction,
    #[error("predicate depth exceeds {MAX_PREDICATE_DEPTH}")]
    PredicateDepth,
    #[error("predicate node count exceeds {MAX_PREDICATE_NODES}")]
    PredicateNodeCount,
    #[error("predicate numeric fields must be nonnegative integers")]
    NonNaturalNumber,
    #[error("within_envelope requires low <= high")]
    ReversedEnvelope,
    #[error("contraction_bound requires ratio_den > 0 and ratio_num < ratio_den")]
    InvalidContractionRatio,
    #[error("digest must be sha256: followed by 64 lowercase hexadecimal characters")]
    InvalidDigest,
}

fn parse<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ValidationError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(ValidationError::DocumentTooLarge);
    }
    serde_json::from_slice(bytes).map_err(|e| ValidationError::Deserialize(e.to_string()))
}

pub fn parse_contract(bytes: &[u8]) -> Result<Contract, ValidationError> {
    let contract: Contract = parse(bytes)?;
    validate_contract(&contract)?;
    Ok(contract)
}

pub fn parse_evidence(bytes: &[u8]) -> Result<Evidence, ValidationError> {
    let evidence: Evidence = parse(bytes)?;
    validate_evidence(&evidence)?;
    Ok(evidence)
}

pub fn validate_contract(contract: &Contract) -> Result<(), ValidationError> {
    if contract.id.trim().is_empty() {
        return Err(ValidationError::EmptyContractId);
    }
    if contract.version != CORE_VERSION {
        return Err(ValidationError::UnsupportedVersion(contract.version));
    }
    if contract.rules.is_empty() || contract.rules.len() > MAX_RULES {
        return Err(ValidationError::RuleCount);
    }

    let mut names = HashSet::with_capacity(contract.rules.len());
    let mut nodes = 0usize;
    for rule in &contract.rules {
        if rule.name.trim().is_empty() || !names.insert(rule.name.as_str()) {
            return Err(ValidationError::RuleNames);
        }
        if matches!(rule.on_fail, Some(VerdictAction::Fail) | None) {
            // FAIL is the default and is valid. This branch is intentionally
            // not used to reject the default; PASS cannot deserialize as an
            // allowed VerdictAction and is therefore rejected at parse time.
        }
        validate_predicate(&rule.pred, 1, &mut nodes)?;
    }
    Ok(())
}

pub fn validate_evidence(evidence: &Evidence) -> Result<(), ValidationError> {
    validate_digest(&evidence.payload_digest)?;
    for digest in &evidence.upstream_hashes {
        validate_digest(digest)?;
    }
    Ok(())
}

fn validate_predicate(
    pred: &Predicate,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), ValidationError> {
    if depth > MAX_PREDICATE_DEPTH {
        return Err(ValidationError::PredicateDepth);
    }
    *nodes += 1;
    if *nodes > MAX_PREDICATE_NODES {
        return Err(ValidationError::PredicateNodeCount);
    }

    match pred {
        Predicate::TruePred => {}
        Predicate::WithinEnvelope { actual, low, high } => {
            let a = natural(actual)?;
            let l = natural(low)?;
            let h = natural(high)?;
            if l > h || a.bits() > usize::MAX as u64 {
                return Err(ValidationError::ReversedEnvelope);
            }
        }
        Predicate::ContractionBound { prev_norm, curr_norm, ratio_num, ratio_den } => {
            let _ = natural(prev_norm)?;
            let _ = natural(curr_norm)?;
            let n = natural(ratio_num)?;
            let d = natural(ratio_den)?;
            if d == 0 || n >= d {
                return Err(ValidationError::InvalidContractionRatio);
            }
        }
        Predicate::HashMatch { expected, actual } => {
            validate_digest(expected)?;
            validate_digest(actual)?;
        }
        Predicate::And { left, right } | Predicate::Or { left, right } => {
            validate_predicate(left, depth + 1, nodes)?;
            validate_predicate(right, depth + 1, nodes)?;
        }
        Predicate::Not { inner } => validate_predicate(inner, depth + 1, nodes)?,
    }
    Ok(())
}

// serde_json::Number with arbitrary_precision preserves integer tokens beyond
// u64. Parse its decimal representation into u128 for this first runtime slice;
// values outside u128 are rejected until the arbitrary-precision evaluator is
// added. The wire specification remains mathematical-integer based.
fn natural(number: &serde_json::Number) -> Result<u128, ValidationError> {
    let raw = number.to_string();
    if raw.starts_with('-') || raw.contains(['.', 'e', 'E']) {
        return Err(ValidationError::NonNaturalNumber);
    }
    raw.parse::<u128>().map_err(|_| ValidationError::NonNaturalNumber)
}

fn validate_digest(value: &str) -> Result<(), ValidationError> {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return Err(ValidationError::InvalidDigest);
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(ValidationError::InvalidDigest);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_minimal_contract() {
        let input = br#"{"id":"smoke","version":1,"rules":[{"name":"r1","pred":{"kind":"true_pred"}}]}"#;
        assert!(parse_contract(input).is_ok());
    }

    #[test]
    fn rejects_unknown_fields() {
        let input = br#"{"id":"smoke","version":1,"unexpected":true,"rules":[{"name":"r1","pred":{"kind":"true_pred"}}]}"#;
        assert!(matches!(parse_contract(input), Err(ValidationError::Deserialize(_))));
    }

    #[test]
    fn rejects_reversed_envelope() {
        let input = br#"{"id":"bad","version":1,"rules":[{"name":"r1","pred":{"kind":"within_envelope","actual":4,"low":8,"high":2}}]}"#;
        assert_eq!(parse_contract(input).unwrap_err(), ValidationError::ReversedEnvelope);
    }

    #[test]
    fn rejects_non_strict_ratio() {
        let input = br#"{"id":"bad","version":1,"rules":[{"name":"r1","pred":{"kind":"contraction_bound","prev_norm":10,"curr_norm":5,"ratio_num":1,"ratio_den":1}}]}"#;
        assert_eq!(parse_contract(input).unwrap_err(), ValidationError::InvalidContractionRatio);
    }

    #[test]
    fn rejects_pass_as_failure_action() {
        let input = br#"{"id":"bad","version":1,"rules":[{"name":"r1","on_fail":"PASS","pred":{"kind":"true_pred"}}]}"#;
        assert!(matches!(parse_contract(input), Err(ValidationError::Deserialize(_))));
    }
}
