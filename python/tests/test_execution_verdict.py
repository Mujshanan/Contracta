from __future__ import annotations
import hashlib,json,unittest
from pathlib import Path
from contracta_execution_log import DOMAIN,GENESIS,ExecutionLogError,_canonical
from contracta_execution_sources import verify_execution_provenance_with_sources_typed
from contracta_verdict import recalculate_execution_log, evaluate_first_match
from contracta_v2 import verify_signed_contract
ROOT=Path(__file__).resolve().parents[2]; GOLD=ROOT/"fixtures"/"v2"/"golden"
FIX=json.loads((GOLD/"independent-verdict-vectors.json").read_text())
SRC=json.loads((GOLD/"execution-source-attestation-vectors.json").read_text())
class IndependentVerdictTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  v=json.loads((GOLD/"golden-vectors.json").read_text())
  cls.contract=verify_signed_contract((GOLD/"minimal.contracta").read_bytes(),(GOLD/"minimal.manifest.json").read_bytes(),v["trust_pin"])
 def bundle(self):
  raw_log=_canonical(SRC["valid_record"])+b"\\n"
  return verify_execution_provenance_with_sources_typed(raw_log,_canonical(SRC["valid_authorization"]),_canonical(SRC["valid_checkpoint"]),[_canonical(SRC["valid_attestation"])],trusted_authorizer_fingerprint=SRC["trusted_authorizer_fingerprint"],trusted_checkpoint_fingerprint=SRC["trusted_checkpoint_fingerprint"],allowed_evaluator_versions=SRC["allowed_evaluator_versions"],trusted_source_policies=SRC["trusted_source_policies"],now_unix=SRC["now_unix"],consumed_nonces=[])
 def log(self,run_id,evidence_digest,source_attestations):
  r={"protocol_version":"contracta.v2.execution-log.v1","evaluator_semantic_version":"contracta.v2.evaluator.v1","contract_digest":self.contract.digest,"run_id":run_id,"evidence_digest":evidence_digest,"source_attestations":source_attestations,"selected_clause":"pass_small","verdict":"PASS","assurance_grade":"SOURCE_ATTESTED","step_index":0,"previous_closure_digest":GENESIS}
  r["closure_digest"]="sha256:"+hashlib.sha256(DOMAIN+_canonical(r)).hexdigest();return _canonical(r)+b"\\n"
 def test_unverified_plain_mapping_is_rejected(self):
  with self.assertRaises(ExecutionLogError) as ctx:
   recalculate_execution_log(self.log("run_eval_001","sha256:"+"1"*64,[]),self.contract,{"source_claims":[]},now_unix=FIX["now_unix"],expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
  self.assertEqual(ctx.exception.code,"EVAL_EVIDENCE_TRUST")
 def test_shared_verified_bundle_binding_vectors(self):
  bundle=self.bundle()
  for vector in FIX["verified_bundle_negative_vectors"]:
   run_id=bundle["run_id"];digest=bundle["evidence_digest"];refs=bundle["source_attestation_digests"]
   op=vector["operation"]
   if op=="run_mismatch":run_id="other_run"
   elif op=="digest_mismatch":digest="sha256:"+"2"*64
   elif op=="attestation_set_mismatch":refs=[]
   elif op!="contract_mismatch":self.fail("unknown vector operation")
   with self.subTest(vector=vector["id"]):
    with self.assertRaises(ExecutionLogError) as ctx:
     recalculate_execution_log(self.log(run_id,digest,refs),self.contract,bundle,now_unix=FIX["now_unix"],expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
    self.assertEqual(ctx.exception.code,vector["expected_code"])
 def test_first_match_semantics(self):
  ast={"rules":[{"clause_id":"first","verdict":"PASS","condition":{"kind":"compare","field_id":"x","operator":"<=","value":50}},{"clause_id":"default","verdict":"ABSTAIN","condition":{"kind":"default"}}]}
  self.assertEqual(evaluate_first_match(ast,{"x":50}),("PASS","first"))
  self.assertEqual(evaluate_first_match(ast,{"x":51}),("ABSTAIN","default"))
  self.assertEqual(evaluate_first_match(ast,{}),("ABSTAIN","first"))
if __name__=="__main__":unittest.main()
