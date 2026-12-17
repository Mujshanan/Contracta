from __future__ import annotations
import hashlib,json,unittest
from pathlib import Path
from contracta_execution_log import DOMAIN,GENESIS,ExecutionLogError,_canonical
from contracta_execution_sources import VerifiedEvidenceBundle, verify_execution_provenance_with_sources_typed
from contracta_verdict import recalculate_execution_log, evaluate_first_match
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from contracta_v2 import verify_signed_contract
ROOT=Path(__file__).resolve().parents[2]; GOLD=ROOT/"fixtures"/"v2"/"golden"
FIX=json.loads((GOLD/"independent-verdict-vectors.json").read_text())
class IndependentVerdictTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  v=json.loads((GOLD/"golden-vectors.json").read_text())
  cls.contract=verify_signed_contract((GOLD/"minimal.contracta").read_bytes(),(GOLD/"minimal.manifest.json").read_bytes(),v["trust_pin"])
 def bundle(self):
  digest="sha256:"+"2"*64
  claim={"attestation_digest":digest,"run_id":"run_eval_001","contract_digest":self.contract.digest,"source_id":"solver","evidence_id":"curr_norm","unit":"count","value_decimal":"50","uncertainty_decimal":"0","measured_at_unix":FIX["now_unix"]}
  data={"run_id":"run_eval_001","contract_digest":self.contract.digest,"evidence_digest":"sha256:"+"1"*64,"source_attestation_digests":[digest],"source_claims":[claim]}
  return VerifiedEvidenceBundle(data,VerifiedEvidenceBundle._seal)
 def log(self,run_id,evidence_digest,source_attestations):
  r={"protocol_version":"contracta.v2.execution-log.v1","evaluator_semantic_version":"contracta.v2.evaluator.v1","contract_digest":self.contract.digest,"run_id":run_id,"evidence_digest":evidence_digest,"source_attestations":source_attestations,"selected_clause":"pass_small","verdict":"PASS","assurance_grade":"SOURCE_ATTESTED","step_index":0,"previous_closure_digest":GENESIS}
  r["closure_digest"]="sha256:"+hashlib.sha256(DOMAIN+_canonical(r)).hexdigest();return _canonical(r)+b"\n"
 def test_unverified_plain_mapping_is_rejected(self):
  with self.assertRaises(ExecutionLogError) as ctx:
   recalculate_execution_log(self.log("run_eval_001","sha256:"+"1"*64,[]),self.contract,{"source_claims":[]},now_unix=FIX["now_unix"],expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
  self.assertEqual(ctx.exception.code,"EVAL_EVIDENCE_TRUST")
 def test_shared_verified_bundle_binding_vectors(self):
  for vector in FIX["verified_bundle_negative_vectors"]:
   bundle=self.bundle()
   run_id=bundle["run_id"];digest=bundle["evidence_digest"];refs=bundle["source_attestation_digests"]
   op=vector["operation"]
   if op=="run_mismatch":run_id="other_run"
   elif op=="digest_mismatch":digest="sha256:"+"2"*64
   elif op=="attestation_set_mismatch":refs=[]
   elif op=="contract_mismatch":bundle._data["contract_digest"]="sha256:"+"3"*64
   else:self.fail("unknown vector operation")
   with self.subTest(vector=vector["id"]):
    with self.assertRaises(ExecutionLogError) as ctx:
     recalculate_execution_log(self.log(run_id,digest,refs),self.contract,bundle,now_unix=FIX["now_unix"],expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
    self.assertEqual(ctx.exception.code,vector["expected_code"])
 def test_first_match_semantics(self):
  ast={"rules":[{"clause_id":"first","verdict":"PASS","condition":{"kind":"compare","field_id":"x","operator":"<=","value":50}},{"clause_id":"default","verdict":"ABSTAIN","condition":{"kind":"default"}}]}
  self.assertEqual(evaluate_first_match(ast,{"x":50}),("PASS","first"))
  self.assertEqual(evaluate_first_match(ast,{"x":51}),("ABSTAIN","default"))
  self.assertEqual(evaluate_first_match(ast,{}),("ABSTAIN","first"))
 def test_oversized_nat_uses_shared_range_error_category(self):
  for vector in FIX["numeric_parity_vectors"]:
   bundle=self.bundle()
   bundle._data["source_claims"][0]["value_decimal"]=vector["value_decimal"]
   with self.subTest(vector=vector["id"]):
    with self.assertRaises(ExecutionLogError) as ctx:
     recalculate_execution_log(self.log(bundle["run_id"],bundle["evidence_digest"],bundle["source_attestation_digests"]),self.contract,bundle,now_unix=FIX["now_unix"],expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
    self.assertEqual(ctx.exception.code,vector["expected_code"])

 def test_positive_signed_provenance_to_all_three_verdicts(self):
  source=GOLD/"at32-e2e.contracta";manifest=GOLD/"at32-e2e.manifest.json"
  vectors=json.loads((GOLD/"execution-source-attestation-vectors.json").read_text())
  contract=verify_signed_contract(source.read_bytes(),manifest.read_bytes(),"sha256:56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c")
  now=FIX["now_unix"]
  source_key=Ed25519PrivateKey.from_private_bytes(bytes(range(32,64)))
  auth_key=Ed25519PrivateKey.from_private_bytes(bytes(range(64,96)))
  checkpoint_key=Ed25519PrivateKey.from_private_bytes(bytes(range(96,128)))
  def public_hex(key):
   from cryptography.hazmat.primitives import serialization
   return key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
  def fingerprint(key):
   return "sha256:"+hashlib.sha256(bytes.fromhex(public_hex(key))).hexdigest()
  source_fp,auth_fp,checkpoint_fp=map(fingerprint,(source_key,auth_key,checkpoint_key))
  calibration="sha256:"+"a"*64
  for case,value,evidence_id,expected,clause in (
   ("pass","50","curr_norm","PASS","pass_small"),
   ("fail","150","curr_norm","FAIL","fail_large"),
   ("abstain","50","aux_norm","ABSTAIN","pass_small"),
  ):
   run_id="at32_e2e_"+case;nonce="at32-e2e-"+case+"-nonce"
   att={"protocol_version":"contracta.v2.source-attestation.v1","attestation_id":"att_"+case,
    "source_id":"solver","source_fingerprint":source_fp,"run_id":run_id,"contract_digest":contract.digest,
    "evidence_id":evidence_id,"quantity":"norm","unit":"count","value_decimal":value,
    "uncertainty_decimal":"0","measured_at_unix":now,"calibration_digest":calibration,
    "method_id":"deterministic-fixture","nonce":nonce,"public_key":public_hex(source_key)}
   att["signature"]=source_key.sign(b"contracta.v2.source-attestation.v1:"+_canonical(att)).hex()
   att_digest="sha256:"+hashlib.sha256(b"contracta.v2.source-attestation.v1:"+_canonical({k:v for k,v in att.items() if k!="signature"})).hexdigest()
   evidence_manifest={"protocol_version":"contracta.v2.evidence-bundle.v1","run_id":run_id,
    "contract_digest":contract.digest,"attestation_digests":[att_digest]}
   evidence_digest="sha256:"+hashlib.sha256(b"contracta.v2.evidence-bundle.v1:"+_canonical(evidence_manifest)).hexdigest()
   record={"protocol_version":"contracta.v2.execution-log.v1","evaluator_semantic_version":"contracta.v2.evaluator.v1",
    "contract_digest":contract.digest,"run_id":run_id,"evidence_digest":evidence_digest,
    "source_attestations":[att_digest],"selected_clause":clause,"verdict":expected,
    "assurance_grade":"SOURCE_ATTESTED","step_index":0,
    "previous_closure_digest":"sha256:"+"0"*64}
   record["closure_digest"]="sha256:"+hashlib.sha256(DOMAIN+_canonical(record)).hexdigest()
   raw_log=_canonical(record)+b"\\n"
   authorization={"protocol_version":"contracta.v2.run-authorization.v1","authorization_id":"auth_"+case,
    "run_id":run_id,"contract_digest":contract.digest,"evaluator_semantic_version":"contracta.v2.evaluator.v1",
    "evidence_digest":evidence_digest,"authorizer_fingerprint":auth_fp,"public_key":public_hex(auth_key)}
   authorization["signature"]=auth_key.sign(b"contracta.v2.run-authorization.v1:"+_canonical(authorization)).hex()
   checkpoint={"protocol_version":"contracta.v2.execution-checkpoint.v1","run_id":run_id,
    "contract_digest":contract.digest,"record_count":1,"final_step_index":0,
    "final_closure_digest":record["closure_digest"],"signer_fingerprint":checkpoint_fp,
    "public_key":public_hex(checkpoint_key)}
   checkpoint["signature"]=checkpoint_key.sign(b"contracta.v2.execution-checkpoint.v1:"+_canonical(checkpoint)).hex()
   policy={"source_id":"solver","fingerprint":source_fp,"quantities":{"norm":["count"]},
    "allowed_methods":["deterministic-fixture"],"allowed_calibration_digests":[calibration],
    "max_age_seconds":3600,"future_skew_seconds":0,"expected_nonce":nonce}
   verified=verify_execution_provenance_with_sources_typed(raw_log,_canonical(authorization),
    _canonical(checkpoint),[_canonical(att)],trusted_authorizer_fingerprint=auth_fp,
    trusted_checkpoint_fingerprint=checkpoint_fp,allowed_evaluator_versions=["contracta.v2.evaluator.v1"],
    trusted_source_policies=[policy],now_unix=now,consumed_nonces=[])
   result=recalculate_execution_log(raw_log,contract,verified,now_unix=now,
    expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
   with self.subTest(case=case):
    self.assertEqual([(x.verdict,x.selected_clause) for x in result],[(expected,clause)])

if __name__=="__main__":unittest.main()
