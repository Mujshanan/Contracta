//! Contracta Core v1 parser, validator, and fail-closed evaluator.

pub mod v2;
pub mod execution_log;
pub mod execution_checkpoint;
pub mod execution_provenance;
pub mod execution_sources;
pub mod execution_verdict;
pub mod nonce_ledger;

use num_bigint::BigUint;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::HashSet;
use std::fmt;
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
    WithinEnvelope { actual: serde_json::Number, low: serde_json::Number, high: serde_json::Number },
    ContractionBound { prev_norm: serde_json::Number, curr_norm: serde_json::Number, ratio_num: serde_json::Number, ratio_den: serde_json::Number },
    HashMatch { expected: String, actual: String },
    And { left: Box<Predicate>, right: Box<Predicate> },
    Or { left: Box<Predicate>, right: Box<Predicate> },
    Not { inner: Box<Predicate> },
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictAction { Fail, Abstain, OutOfEnvelope, InvalidEvidence }

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub well_formed: bool,
    pub in_envelope: bool,
    pub upstream_hashes: Vec<String>,
    pub payload_digest: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContractaError {
    #[error("parse error at {path}: {detail}")]
    Parse { path: String, detail: String },
    #[error("schema error at {path}: {detail}")]
    Schema { path: String, detail: String },
    #[error("invalid version: expected {expected}, found {found}")]
    InvalidVersion { expected: u64, found: u64 },
    #[error("empty identifier: {field}")]
    EmptyIdentifier { field: String },
    #[error("invalid envelope bounds in rule {rule}")]
    InvalidEnvelopeBounds { rule: String },
    #[error("zero contraction denominator in rule {rule}")]
    ZeroContractionDenominator { rule: String },
    #[error("invalid contraction ratio in rule {rule}")]
    InvalidContractionRatio { rule: String },
    #[error("predicate depth limit {max_depth} exceeded (found {found})")]
    DepthLimitExceeded { max_depth: usize, found: usize },
    #[error("predicate node limit {max_nodes} exceeded (found {found})")]
    NodeLimitExceeded { max_nodes: usize, found: usize },
    #[error("document size limit {max_bytes} exceeded (found {found_bytes})")]
    DocumentTooLarge { max_bytes: usize, found_bytes: usize },
    #[error("invalid nonnegative integer at {path}: {detail}")]
    InvalidInteger { path: String, detail: String },
    #[error("invalid digest at {path}")]
    InvalidDigest { path: String },
    #[error("serialization error: {detail}")]
    Serialization { detail: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredicateResult { True, False, Unknown, Error }

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Verdict {
    Pass = 0,
    Fail = 1,
    Abstain = 2,
    OutOfEnvelope = 3,
    InvalidEvidence = 4,
}

// Kept separate from input errors: a valid request can evaluate to any verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceAssessment {
    well_formed: bool,
    in_envelope: bool,
}
impl EvidenceAssessment {
    /// Construct only after the verifier independently checks evidence structure
    /// and envelope membership. Do not copy producer-supplied Boolean flags here.
    pub fn from_independent_verification(well_formed: bool, in_envelope: bool) -> Self {
        Self { well_formed, in_envelope }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOutcome {
    pub rule: String,
    pub predicate: PredicateResult,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationResult {
    pub verdict: Verdict,
    pub short_circuited: bool,
    pub short_circuit_code: Option<&'static str>,
    pub triggered_rules: Vec<String>,
    pub rule_outcomes: Vec<RuleOutcome>,
}

struct NoDuplicateKeys;
impl<'de> DeserializeSeed<'de> for NoDuplicateKeys {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(NoDuplicateVisitor)
    }
}
struct NoDuplicateVisitor;
impl<'de> Visitor<'de> for NoDuplicateVisitor {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("any JSON value without duplicate object keys") }
    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> { Ok(()) }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> { Ok(()) }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> { Ok(()) }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> { Ok(()) }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<(), E> { Ok(()) }
    fn visit_string<E: serde::de::Error>(self, _: String) -> Result<(), E> { Ok(()) }
    fn visit_none<E: serde::de::Error>(self) -> Result<(), E> { Ok(()) }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> { Ok(()) }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(NoDuplicateKeys)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!("duplicate object key: {key}")));
            }
            map.next_value_seed(NoDuplicateKeys)?;
        }
        Ok(())
    }
    fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<(), E> { Ok(()) }
    fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<(), E> { Ok(()) }
}

fn reject_duplicate_keys(bytes: &[u8]) -> Result<(), ContractaError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    NoDuplicateKeys.deserialize(&mut de).map_err(|e| ContractaError::Parse { path: "$".into(), detail: e.to_string() })?;
    de.end().map_err(|e| ContractaError::Parse { path: "$".into(), detail: e.to_string() })
}

fn parse<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ContractaError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(ContractaError::DocumentTooLarge { max_bytes: MAX_DOCUMENT_BYTES, found_bytes: bytes.len() });
    }
    reject_duplicate_keys(bytes)?;
    serde_json::from_slice(bytes).map_err(|e| ContractaError::Parse { path: "$".into(), detail: e.to_string() })
}

pub fn parse_contract(bytes: &[u8]) -> Result<Contract, ContractaError> {
    let contract: Contract = parse(bytes)?;
    validate_contract(&contract)?;
    Ok(contract)
}
pub fn parse_evidence(bytes: &[u8]) -> Result<Evidence, ContractaError> {
    let evidence: Evidence = parse(bytes)?;
    validate_evidence(&evidence)?;
    Ok(evidence)
}

pub fn validate_contract(contract: &Contract) -> Result<(), ContractaError> {
    if contract.id.trim().is_empty() { return Err(ContractaError::EmptyIdentifier { field: "contract.id".into() }); }
    if contract.version != CORE_VERSION { return Err(ContractaError::InvalidVersion { expected: CORE_VERSION, found: contract.version }); }
    if contract.rules.is_empty() || contract.rules.len() > MAX_RULES {
        return Err(ContractaError::Schema { path: "rules".into(), detail: format!("expected 1..={MAX_RULES} rules") });
    }
    let mut names = HashSet::new();
    let mut nodes = 0usize;
    for rule in &contract.rules {
        if rule.name.trim().is_empty() { return Err(ContractaError::EmptyIdentifier { field: "rules[].name".into() }); }
        if !names.insert(rule.name.as_str()) { return Err(ContractaError::Schema { path: format!("rules[{}].name", rule.name), detail: "duplicate rule name".into() }); }
        validate_predicate(&rule.pred, &rule.name, 1, &mut nodes)?;
    }
    Ok(())
}
pub fn validate_evidence(evidence: &Evidence) -> Result<(), ContractaError> {
    validate_digest(&evidence.payload_digest, "payload_digest")?;
    for (i, digest) in evidence.upstream_hashes.iter().enumerate() { validate_digest(digest, &format!("upstream_hashes[{i}]"))?; }
    Ok(())
}
fn validate_predicate(pred: &Predicate, rule: &str, depth: usize, nodes: &mut usize) -> Result<(), ContractaError> {
    if depth > MAX_PREDICATE_DEPTH { return Err(ContractaError::DepthLimitExceeded { max_depth: MAX_PREDICATE_DEPTH, found: depth }); }
    *nodes += 1;
    if *nodes > MAX_PREDICATE_NODES { return Err(ContractaError::NodeLimitExceeded { max_nodes: MAX_PREDICATE_NODES, found: *nodes }); }
    match pred {
        Predicate::TruePred => {}
        Predicate::WithinEnvelope { actual, low, high } => {
            let _ = natural(actual, "actual")?;
            let l = natural(low, "low")?;
            let h = natural(high, "high")?;
            if l > h { return Err(ContractaError::InvalidEnvelopeBounds { rule: rule.into() }); }
        }
        Predicate::ContractionBound { prev_norm, curr_norm, ratio_num, ratio_den } => {
            let _ = natural(prev_norm, "prev_norm")?;
            let _ = natural(curr_norm, "curr_norm")?;
            let n = natural(ratio_num, "ratio_num")?;
            let d = natural(ratio_den, "ratio_den")?;
            if d == BigUint::from(0u8) { return Err(ContractaError::ZeroContractionDenominator { rule: rule.into() }); }
            if n >= d { return Err(ContractaError::InvalidContractionRatio { rule: rule.into() }); }
        }
        Predicate::HashMatch { expected, actual } => { validate_digest(expected, "expected")?; validate_digest(actual, "actual")?; }
        Predicate::And { left, right } | Predicate::Or { left, right } => {
            validate_predicate(left, rule, depth + 1, nodes)?;
            validate_predicate(right, rule, depth + 1, nodes)?;
        }
        Predicate::Not { inner } => validate_predicate(inner, rule, depth + 1, nodes)?,
    }
    Ok(())
}
fn natural(number: &serde_json::Number, path: &str) -> Result<BigUint, ContractaError> {
    let raw = number.to_string();
    if raw.starts_with('-') || raw.contains('.') || raw.contains('e') || raw.contains('E') {
        return Err(ContractaError::InvalidInteger { path: path.into(), detail: "expected a nonnegative integer token".into() });
    }
    BigUint::parse_bytes(raw.as_bytes(), 10).ok_or_else(|| ContractaError::InvalidInteger { path: path.into(), detail: "invalid integer".into() })
}
fn validate_digest(value: &str, path: &str) -> Result<(), ContractaError> {
    let valid = value.strip_prefix("sha256:").map(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).unwrap_or(false);
    if valid { Ok(()) } else { Err(ContractaError::InvalidDigest { path: path.into() }) }
}

fn eval_predicate(pred: &Predicate) -> PredicateResult {
    match pred {
        Predicate::TruePred => PredicateResult::True,
        Predicate::WithinEnvelope { actual, low, high } => match (natural(actual, "actual"), natural(low, "low"), natural(high, "high")) {
            (Ok(a), Ok(l), Ok(h)) => if l <= a && a <= h { PredicateResult::True } else { PredicateResult::False },
            _ => PredicateResult::Error,
        },
        Predicate::ContractionBound { prev_norm, curr_norm, ratio_num, ratio_den } => {
            match (natural(prev_norm, "prev_norm"), natural(curr_norm, "curr_norm"), natural(ratio_num, "ratio_num"), natural(ratio_den, "ratio_den")) {
                (Ok(p), Ok(c), Ok(n), Ok(d)) if d != BigUint::from(0u8) => if &c * &d <= &p * &n { PredicateResult::True } else { PredicateResult::False },
                _ => PredicateResult::Error,
            }
        }
        Predicate::HashMatch { expected, actual } => if expected == actual { PredicateResult::True } else { PredicateResult::False },
        Predicate::And { left, right } => combine_and(eval_predicate(left), eval_predicate(right)),
        Predicate::Or { left, right } => combine_or(eval_predicate(left), eval_predicate(right)),
        Predicate::Not { inner } => match eval_predicate(inner) { PredicateResult::True => PredicateResult::False, PredicateResult::False => PredicateResult::True, x => x },
    }
}
fn combine_and(a: PredicateResult, b: PredicateResult) -> PredicateResult {
    if a == PredicateResult::Error || b == PredicateResult::Error { PredicateResult::Error }
    else if a == PredicateResult::False || b == PredicateResult::False { PredicateResult::False }
    else if a == PredicateResult::True && b == PredicateResult::True { PredicateResult::True }
    else { PredicateResult::Unknown }
}
fn combine_or(a: PredicateResult, b: PredicateResult) -> PredicateResult {
    if a == PredicateResult::Error || b == PredicateResult::Error { PredicateResult::Error }
    else if a == PredicateResult::True || b == PredicateResult::True { PredicateResult::True }
    else if a == PredicateResult::False && b == PredicateResult::False { PredicateResult::False }
    else { PredicateResult::Unknown }
}
fn action_verdict(action: Option<VerdictAction>) -> Verdict {
    match action.unwrap_or(VerdictAction::Fail) {
        VerdictAction::Fail => Verdict::Fail,
        VerdictAction::Abstain => Verdict::Abstain,
        VerdictAction::OutOfEnvelope => Verdict::OutOfEnvelope,
        VerdictAction::InvalidEvidence => Verdict::InvalidEvidence,
    }
}
pub fn evaluate(contract: &Contract, assessment: EvidenceAssessment) -> Result<EvaluationResult, ContractaError> {
    validate_contract(contract)?;
    if !assessment.well_formed {
        return Ok(EvaluationResult { verdict: Verdict::InvalidEvidence, short_circuited: true, short_circuit_code: Some("INVALID_EVIDENCE"), triggered_rules: vec![], rule_outcomes: vec![] });
    }
    if !assessment.in_envelope {
        return Ok(EvaluationResult { verdict: Verdict::OutOfEnvelope, short_circuited: true, short_circuit_code: Some("OUT_OF_ENVELOPE"), triggered_rules: vec![], rule_outcomes: vec![] });
    }
    let mut outcomes = Vec::with_capacity(contract.rules.len());
    let mut triggered = Vec::new();
    let mut aggregate = Verdict::Pass;
    for rule in &contract.rules {
        let predicate = eval_predicate(&rule.pred);
        let verdict = match predicate {
            PredicateResult::True => Verdict::Pass,
            PredicateResult::False => action_verdict(rule.on_fail),
            PredicateResult::Unknown => Verdict::Abstain,
            PredicateResult::Error => Verdict::InvalidEvidence,
        };
        if verdict != Verdict::Pass { triggered.push(rule.name.clone()); }
        aggregate = std::cmp::max(aggregate, verdict);
        outcomes.push(RuleOutcome { rule: rule.name.clone(), predicate, verdict });
    }
    triggered.sort();
    Ok(EvaluationResult { verdict: aggregate, short_circuited: false, short_circuit_code: None, triggered_rules: triggered, rule_outcomes: outcomes })
}
