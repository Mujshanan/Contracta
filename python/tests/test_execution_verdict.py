from __future__ import annotations
import hashlib,json,unittest
from pathlib import Path
from contracta_execution_log import DOMAIN,GENESIS,ExecutionLogError,_canonical
from contracta_verdict import recalculate_execution_log, evaluate_first_match
from contracta_v2 import verify_signed_contract
ROOT=Path(__file__).resolve().parents[2]; GOLD=ROOT/"fixtures"/"v2"/"golden"
FIX=json.loads((GOLD/"independent-verdict-vectors.json").read_text())
class IndependentVerdictTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  v=json.loads((GOLD/"golden-vectors.json").read_text())
  cls.contract=verify_signed_contract((GOLD/"minimal.contracta").read_bytes(),(GOLD/"minimal.manifest.json").read_bytes(),v["trust_pin"])
 def log(self,verdict="PASS",clause="pass_small"):
  r={"protocol_version":"contracta.v2.execution-log.v1","evaluator_semantic_version":"contracta.v2.evaluator.v1","contract_digest":self.contract.digest,"run_id":"run_eval_001","evidence_digest":"sha256:"+"1"*64,"source_attestations":[],"selected_clause":clause,"verdict":verdict,"assurance_grade":"SOURCE_ATTESTED","step_index":0,"previous_closure_digest":GENESIS}
  r["closure_digest"]="sha256:"+hashlib.sha256(DOMAIN+_canonical(r)).hexdigest();return _canonical(r)+b"\\n"
 def test_plain_claim_mapping_is_not_a_verified_capability(self):
  claim={"run_id":"run_eval_001","contract_digest":self.contract.digest,"source_id":"solver","evidence_id":"curr_norm","unit":"count","value_decimal":"50","uncertainty_decimal":"0","measured_at_unix":FIX["now_unix"]}
  with self.assertRaises(ExecutionLogError) as ctx:
   recalculate_execution_log(self.log(),self.contract,{"source_claims":[claim]},now_unix=FIX["now_unix"],expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
  self.assertEqual(ctx.exception.code,"EVAL_EVIDENCE_TRUST")
 def test_first_match_semantics(self):
  ast={"rules":[{"clause_id":"first","verdict":"PASS","condition":{"kind":"compare","field_id":"x","operator":"<=","value":50}},{"clause_id":"default","verdict":"ABSTAIN","condition":{"kind":"default"}}]}
  self.assertEqual(evaluate_first_match(ast,{"x":50}),("PASS","first"))
  self.assertEqual(evaluate_first_match(ast,{"x":51}),("ABSTAIN","default"))
  self.assertEqual(evaluate_first_match(ast,{}),("ABSTAIN","first"))
if __name__=="__main__":unittest.main()
