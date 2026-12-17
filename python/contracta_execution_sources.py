"""Signed source-attestation and evidence-bundle verification for Contracta v2."""
from __future__ import annotations
import hashlib, json, re, copy
from typing import Any, Iterable, Mapping
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from contracta_execution_log import ExecutionLogError, _canonical, _pairs, verify_execution_log
from contracta_execution_provenance import verify_execution_provenance

DOMAIN=b"contracta.v2.source-attestation.v1:"
PROFILE="contracta.v2.source-attestation.v1"
BUNDLE_DOMAIN=b"contracta.v2.evidence-bundle.v1:"
BUNDLE_PROFILE="contracta.v2.evidence-bundle.v1"
KEYS={"protocol_version","attestation_id","source_id","source_fingerprint","run_id","contract_digest","evidence_id","quantity","unit","value_decimal","uncertainty_decimal","measured_at_unix","calibration_digest","method_id","nonce","public_key","signature"}
DIGEST=re.compile(r"sha256:[0-9a-f]{64}\Z")
HEX_KEY=re.compile(r"[0-9a-f]{64}\Z")
HEX_SIG=re.compile(r"[0-9a-f]{128}\Z")
DECIMAL=re.compile(r"(?:0|[1-9][0-9]*)(?:\.[0-9]*[1-9])?\Z")
def _reject(code:str,message:str)->None: raise ExecutionLogError(code,message)

def _parse_attestation(raw:bytes)->dict[str,Any]:
    if type(raw) is not bytes: _reject("SOURCE_ENCODING","attestation must be bytes")
    try: text=raw.decode("ascii")
    except UnicodeDecodeError: _reject("SOURCE_ENCODING","attestation must be ASCII")
    try: obj=json.loads(text,object_pairs_hook=_pairs,parse_constant=lambda _: _reject("SOURCE_SCHEMA","non-finite JSON"))
    except ExecutionLogError: raise
    except (json.JSONDecodeError,TypeError) as exc: _reject("SOURCE_CANONICALIZATION",str(exc))
    if type(obj) is not dict or set(obj)!=KEYS: _reject("SOURCE_SCHEMA","attestation must contain exactly the specified fields")
    if _canonical(obj).decode("ascii")!=text: _reject("SOURCE_CANONICALIZATION","attestation JSON is not canonical")
    return obj

def verify_source_attestation(
    raw:bytes, *, source_policy:dict[str,Any], run_id:str, contract_digest:str,
    now_unix:int, consumed_nonces:Iterable[str]=(),
)->dict[str,Any]:
    """Verify one signed source claim under an independently provisioned source policy."""
    if type(now_unix) is not int or not 0<=now_unix<=(1<<63)-1:
        _reject("SOURCE_TIME","now_unix must be a nonnegative signed-64-bit integer")
    a=_parse_attestation(raw)
    if a["protocol_version"]!=PROFILE: _reject("SOURCE_SCHEMA","unsupported source-attestation profile")
    for k in ("attestation_id","source_id","run_id","evidence_id","quantity","unit","method_id","nonce"):
        if type(a[k]) is not str or not a[k]: _reject("SOURCE_SCHEMA",f"{k} must be a nonempty string")
    for k in ("source_fingerprint","contract_digest","calibration_digest"):
        if type(a[k]) is not str or not DIGEST.fullmatch(a[k]): _reject("SOURCE_SCHEMA",f"{k} must be a canonical SHA-256 digest")
    for k in ("value_decimal","uncertainty_decimal"):
        if type(a[k]) is not str or not DECIMAL.fullmatch(a[k]): _reject("SOURCE_SCHEMA",f"{k} must be a canonical nonnegative decimal string")
    if type(a["measured_at_unix"]) is not int or not 0<=a["measured_at_unix"]<=(1<<63)-1: _reject("SOURCE_SCHEMA","measured_at_unix must be a nonnegative signed-64-bit integer")
    if type(a["public_key"]) is not str or not HEX_KEY.fullmatch(a["public_key"]): _reject("SOURCE_SCHEMA","public_key must be 32-byte lowercase hex")
    if type(a["signature"]) is not str or not HEX_SIG.fullmatch(a["signature"]): _reject("SOURCE_SCHEMA","signature must be 64-byte lowercase hex")
    if a["run_id"]!=run_id or a["contract_digest"]!=contract_digest: _reject("SOURCE_BINDING","source attestation belongs to another run or contract")
    if not isinstance(source_policy,dict) or source_policy.get("source_id")!=a["source_id"]: _reject("SOURCE_POLICY","no matching external source policy")
    if source_policy.get("fingerprint")!=a["source_fingerprint"]: _reject("SOURCE_TRUST","source fingerprint does not match external source policy")
    pub=bytes.fromhex(a["public_key"])
    actual="sha256:"+hashlib.sha256(pub).hexdigest()
    if actual!=a["source_fingerprint"]: _reject("SOURCE_KEY","source fingerprint does not match public key")
    signed=dict(a); sig=bytes.fromhex(signed.pop("signature"))
    try: Ed25519PublicKey.from_public_bytes(pub).verify(sig,DOMAIN+_canonical(signed))
    except (InvalidSignature,ValueError): _reject("SOURCE_SIGNATURE","source attestation signature is invalid")
    quantities=source_policy.get("quantities")
    if not isinstance(quantities,dict) or a["unit"] not in quantities.get(a["quantity"],[]): _reject("SOURCE_POLICY","quantity/unit pair is not allowed by source policy")
    if a["method_id"] not in source_policy.get("allowed_methods",[]): _reject("SOURCE_POLICY","measurement method is not allowed")
    if a["calibration_digest"] not in source_policy.get("allowed_calibration_digests",[]): _reject("SOURCE_CALIBRATION","calibration reference is not trusted by source policy")
    if a["nonce"]!=source_policy.get("expected_nonce"): _reject("SOURCE_REPLAY","attestation nonce does not match the externally issued challenge")
    if a["nonce"] in set(consumed_nonces): _reject("SOURCE_REPLAY","attestation nonce was already consumed")
    max_age=source_policy.get("max_age_seconds")
    future_skew=source_policy.get("future_skew_seconds")
    if type(max_age) is not int or not 0<=max_age<=(1<<63)-1:
        _reject("SOURCE_POLICY","max_age_seconds must be a nonnegative signed-64-bit integer")
    if type(future_skew) is not int or not 0<=future_skew<=(1<<63)-1:
        _reject("SOURCE_POLICY","future_skew_seconds must be a nonnegative signed-64-bit integer")
    age=now_unix-a["measured_at_unix"]
    if age < -future_skew or age > max_age:
        _reject("SOURCE_FRESHNESS","measurement is outside the externally configured freshness window")
    digest="sha256:"+hashlib.sha256(DOMAIN+_canonical(signed)).hexdigest()
    return {"attestation_digest":digest,"source_id":a["source_id"],"run_id":a["run_id"],"contract_digest":a["contract_digest"],"evidence_id":a["evidence_id"],
            "quantity":a["quantity"],"unit":a["unit"],"value_decimal":a["value_decimal"],
            "uncertainty_decimal":a["uncertainty_decimal"],"measured_at_unix":a["measured_at_unix"],
            "calibration_digest":a["calibration_digest"],"nonce":a["nonce"]}

class VerifiedEvidenceBundle(Mapping[str, Any]):
    """Read-only result created only by the source verifier API."""
    __slots__ = ("_data",)
    _seal = object()

    def __init__(self, data: dict[str, Any], seal: object):
        if seal is not self._seal:
            raise TypeError("VerifiedEvidenceBundle must be created by the verifier")
        self._data = dict(data)

    def __getitem__(self, key: str) -> Any:
        return copy.deepcopy(self._data[key])

    def __iter__(self):
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


def verify_execution_provenance_with_sources(
    raw_log:bytes, authorization_raw:bytes, checkpoint_raw:bytes, source_attestations:Iterable[bytes], *,
    trusted_authorizer_fingerprint:str, trusted_checkpoint_fingerprint:str,
    allowed_evaluator_versions:tuple[str,...]|list[str],
    trusted_source_policies:Iterable[dict[str,Any]], now_unix:int,
    consumed_nonces:Iterable[str]=(),
)->dict[str,Any]:
    """Verify two-key run provenance and every signed source statement referenced by its log."""
    base=verify_execution_provenance(raw_log,authorization_raw,checkpoint_raw,
        trusted_authorizer_fingerprint=trusted_authorizer_fingerprint,
        trusted_checkpoint_fingerprint=trusted_checkpoint_fingerprint,
        allowed_evaluator_versions=allowed_evaluator_versions)
    policies={}
    for policy in trusted_source_policies:
        if not isinstance(policy, dict) or type(policy.get("source_id")) is not str or not policy["source_id"]:
            _reject("SOURCE_POLICY", "each source policy must have a nonempty source_id")
        if policy["source_id"] in policies:
            _reject("SOURCE_POLICY", "duplicate source_id in external trust policy")
        policies[policy["source_id"]] = policy
    if len(policies)==0: _reject("SOURCE_POLICY","at least one trusted source policy is required")
    verified=[]; seen_nonces=set(consumed_nonces); seen_ids=set()
    for raw in source_attestations:
        # Parse once to select policy; verification reparses and checks the complete schema.
        a=_parse_attestation(raw)
        sid=a.get("source_id")
        if sid not in policies: _reject("SOURCE_POLICY","source is not present in external trust policy")
        item=verify_source_attestation(raw,source_policy=policies[sid],run_id=base["run_id"],
            contract_digest=base["contract_digest"],now_unix=now_unix,consumed_nonces=seen_nonces)
        if item["nonce"] in seen_nonces: _reject("SOURCE_REPLAY","duplicate or previously consumed nonce")
        if a["attestation_id"] in seen_ids: _reject("SOURCE_REPLAY","duplicate attestation identifier")
        seen_nonces.add(item["nonce"]); seen_ids.add(a["attestation_id"]); verified.append(item)
    if not verified: _reject("SOURCE_MISSING","no source attestations were supplied")
    digests=sorted(x["attestation_digest"] for x in verified)
    if len(set(digests))!=len(digests): _reject("SOURCE_REPLAY","duplicate source attestation")
    manifest={"protocol_version":BUNDLE_PROFILE,"run_id":base["run_id"],
              "contract_digest":base["contract_digest"],"attestation_digests":digests}
    evidence_digest="sha256:"+hashlib.sha256(BUNDLE_DOMAIN+_canonical(manifest)).hexdigest()
    if evidence_digest!=base["evidence_digest"]: _reject("SOURCE_BUNDLE_BINDING","verified source set does not match the authorizer's evidence digest")
    closures=verify_execution_log(raw_log)
    records=[json.loads(line) for line in raw_log.decode("ascii")[:-1].split("\n")]
    for row in records:
        if row["source_attestations"]!=digests: _reject("SOURCE_LOG_BINDING","execution record source references differ from verified source attestations")
    return {**base,"source_attestation_digests":digests,"source_count":len(verified),
            "evidence_digest":evidence_digest,"source_claims":verified,"final_closure_digest":closures[-1]}


def verify_execution_provenance_with_sources_typed(*args: Any, **kwargs: Any) -> VerifiedEvidenceBundle:
    """Return a verifier-issued evidence capability for verdict recalculation."""
    data = verify_execution_provenance_with_sources(*args, **kwargs)
    return VerifiedEvidenceBundle(data, VerifiedEvidenceBundle._seal)
