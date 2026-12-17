from __future__ import annotations
import hashlib,json,unittest
from pathlib import Path
from contracta_execution_log import DOMAIN,GENESIS,ExecutionLogError,_canonical
from contracta_verdict import recalculate_execution_log
from contracta_v2 import verify_signed_contract
ROOT=Path(__file__).resolve().parents[2]; GOLD=ROOT/"fixtures"/"v2"/"golden"
FIX=json.loads((GOLD/"independent-verdict-vectors.json").read_text())
class IndependentVerdictTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  v=json.loads((GOLD/"golden-vectors.json").read_text())
  cls.contract=verify_signed_contract((GOLD/"minimal.contracta").read_bytes(),(GOLD/"minimal.manifest.json").read_bytes(),v["trust_pin"])
 def claim(self,value="50",**kw):
  c={"run_id":"run_eval_001","contract_digest":self.contract.digest,"source_id":"solver","evidence_id":"curr_norm","unit":"count","value_decimal":value,"uncertainty_decimal":"0","measured_at_unix":FIX["now_unix"]};c.update(kw);return c
 def log(self,verdict="PASS",clause="pass_small"):
  r={"protocol_version":"contracta.v2.execution-log.v1","evaluator_semantic_version":"contracta.v2.evaluator.v1","contract_digest":self.contract.digest,"run_id":"run_eval_001","evidence_digest":"sha256:"+"1"*64,"source_attestations":[],"selected_clause":clause,"verdict":verdict,"assurance_grade":"SOURCE_ATTESTED","step_index":0,"previous_closure_digest":GENESIS}
  r["closure_digest"]="sha256:"+hashlib.sha256(DOMAIN+_canonical(r)).hexdigest();return _canonical(r)+b"\n"
 def run_eval(self,c,v,k,now=None): return recalculate_execution_log(self.log(v,k),self.contract,[] if c is None else [c],now_unix=FIX["now_unix"] if now is None else now,expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
 def test_shared_positive_vectors(self):
  for x in FIX["cases"]:
   with self.subTest(vector=x["id"]):
    c=None if x["value_decimal"] is None else self.claim(x["value_decimal"]);r=self.run_eval(c,x["expected_verdict"],x["expected_clause"])[0]
    self.assertEqual((r.verdict,r.selected_clause),(x["expected_verdict"],x["expected_clause"]))
 def test_shared_negative_vectors(self):
  for x in FIX["negative_vectors"]:
   c=self.claim();v="PASS";k="pass_small";now=FIX["now_unix"];op=x["operation"]
   if op=="out_of_range":c["value_decimal"]="1000001"
   elif op=="wrong_source":c["source_id"]="other"
   elif op=="wrong_unit":c["unit"]="m"
   elif op=="uncertainty":c["uncertainty_decimal"]="0.1"
   elif op=="stale":now+=2
   elif op=="wrong_verdict":v="FAIL"
   elif op=="wrong_clause":k="default"
   with self.subTest(vector=x["id"]):
    with self.assertRaises(ExecutionLogError) as ctx:self.run_eval(c,v,k,now)
    self.assertEqual(ctx.exception.code,x["expected_code"])
 def test_unpinned_evaluator_version_rejected(self):
  with self.assertRaises(ExecutionLogError) as ctx:recalculate_execution_log(self.log(),self.contract,[self.claim()],now_unix=FIX["now_unix"],expected_evaluator_semantic_version="contracta.v2.evaluator.v2")
  self.assertEqual(ctx.exception.code,"EVAL_EVALUATOR_POLICY")
 def test_unverified_contract_object_rejected(self):
  with self.assertRaises(ExecutionLogError) as ctx:recalculate_execution_log(self.log(),object(),[self.claim()],now_unix=FIX["now_unix"],expected_evaluator_semantic_version="contracta.v2.evaluator.v1")
  self.assertEqual(ctx.exception.code,"EVAL_CONTRACT_TRUST")
if __name__=="__main__":unittest.main()
