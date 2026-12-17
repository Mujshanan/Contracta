"""Run authorization and two-key provenance verification for Contracta v2."""
from __future__ import annotations
import hashlib, json, re
from typing import Any
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from contracta_execution_log import ExecutionLogError, _canonical, _pairs, verify_execution_log
from contracta_execution_checkpoint import verify_execution_checkpoint

DOMAIN=b"contracta.v2.run-authorization.v1:"
PROFILE="contracta.v2.run-authorization.v1"
KEYS={"protocol_version","authorization_id","run_id","contract_digest","evaluator_semantic_version","evidence_digest","authorizer_fingerprint","public_key","signature"}
DIGEST=re.compile(r"sha256:[0-9a-f]{64}\Z")
HEX_KEY=re.compile(r"[0-9a-f]{64}\Z")
HEX_SIG=re.compile(r"[0-9a-f]{128}\Z")
def _reject(code:str,message:str)->None: raise ExecutionLogError(code,message)

def verify_execution_provenance(
    raw_log:bytes, authorization_raw:bytes, checkpoint_raw:bytes, *,
    trusted_authorizer_fingerprint:str, trusted_checkpoint_fingerprint:str,
    allowed_evaluator_versions:tuple[str,...] | list[str],
)->dict[str,Any]:
    """Verify authorization, log, and checkpoint under independently supplied policy.

    Authorization and checkpoint keys must be distinct. Trust pins and evaluator
    allowlist are verifier policy inputs, never read from the untrusted envelope.
    """
    closures=verify_execution_log(raw_log)
    try: text=authorization_raw.decode("ascii")
    except (AttributeError,UnicodeDecodeError): _reject("PROVENANCE_ENCODING","authorization must be ASCII bytes")
    try:
        auth=json.loads(text,object_pairs_hook=_pairs,parse_constant=lambda _: _reject("PROVENANCE_SCHEMA","non-finite JSON"))
    except ExecutionLogError: raise
    except (json.JSONDecodeError,TypeError) as exc: _reject("PROVENANCE_CANONICALIZATION",str(exc))
    if type(auth) is not dict or set(auth)!=KEYS: _reject("PROVENANCE_SCHEMA","authorization must contain exactly the specified fields")
    if _canonical(auth).decode("ascii")!=text: _reject("PROVENANCE_CANONICALIZATION","authorization is not canonical JSON")
    if auth["protocol_version"]!=PROFILE: _reject("PROVENANCE_SCHEMA","unsupported authorization profile")
    for field in ("authorization_id","run_id","evaluator_semantic_version"):
        if type(auth[field]) is not str or not auth[field]: _reject("PROVENANCE_SCHEMA",f"{field} must be a nonempty string")
    for field in ("contract_digest","evidence_digest","authorizer_fingerprint"):
        if type(auth[field]) is not str or not DIGEST.fullmatch(auth[field]): _reject("PROVENANCE_SCHEMA",f"{field} must be a canonical SHA-256 digest")
    if type(auth["public_key"]) is not str or not HEX_KEY.fullmatch(auth["public_key"]): _reject("PROVENANCE_SCHEMA","public_key must be 32-byte lowercase hex")
    if type(auth["signature"]) is not str or not HEX_SIG.fullmatch(auth["signature"]): _reject("PROVENANCE_SCHEMA","signature must be 64-byte lowercase hex")
    if type(trusted_authorizer_fingerprint) is not str or not DIGEST.fullmatch(trusted_authorizer_fingerprint): _reject("PROVENANCE_TRUST","invalid external authorizer trust pin")
    if auth["authorizer_fingerprint"]!=trusted_authorizer_fingerprint: _reject("PROVENANCE_TRUST","authorizer does not match external trust pin")
    pub=bytes.fromhex(auth["public_key"])
    actual="sha256:"+hashlib.sha256(pub).hexdigest()
    if actual!=auth["authorizer_fingerprint"]: _reject("PROVENANCE_KEY","authorizer fingerprint does not match public key")
    signed=dict(auth); signature=bytes.fromhex(signed.pop("signature"))
    try: Ed25519PublicKey.from_public_bytes(pub).verify(signature,DOMAIN+_canonical(signed))
    except (InvalidSignature,ValueError): _reject("PROVENANCE_SIGNATURE","run authorization signature is invalid")
    if auth["evaluator_semantic_version"] not in allowed_evaluator_versions:
        _reject("PROVENANCE_POLICY","evaluator semantic version is not authorized by verifier policy")
    if trusted_checkpoint_fingerprint==trusted_authorizer_fingerprint:
        _reject("PROVENANCE_ROLE_SEPARATION","authorizer and execution-attestor trust pins must be distinct")
    # The signed authorization is bound to the exact run, contract, evaluator,
    # and evidence bundle repeated in every execution record.
    records=[json.loads(line) for line in raw_log.decode("ascii")[:-1].split("\\n")]
    for row in records:
        if (row["run_id"]!=auth["run_id"] or row["contract_digest"]!=auth["contract_digest"]
            or row["evaluator_semantic_version"]!=auth["evaluator_semantic_version"]
            or row["evidence_digest"]!=auth["evidence_digest"]):
            _reject("PROVENANCE_BINDING","execution record differs from signed run authorization")
    checkpoint=verify_execution_checkpoint(raw_log,checkpoint_raw,trusted_checkpoint_fingerprint)
    if checkpoint["signer_fingerprint"]==actual: _reject("PROVENANCE_ROLE_SEPARATION","execution attestor must use a distinct key")
    return {
        "authorization_id":auth["authorization_id"],"run_id":auth["run_id"],
        "contract_digest":auth["contract_digest"],"evaluator_semantic_version":auth["evaluator_semantic_version"],
        "evidence_digest":auth["evidence_digest"],"authorizer_fingerprint":actual,
        "checkpoint_signer_fingerprint":checkpoint["signer_fingerprint"],
        "record_count":len(closures),"final_closure_digest":closures[-1],
    }
