from __future__ import annotations
import copy,json,unittest
from pathlib import Path
from contracta_execution_log import ExecutionLogError
from contracta_execution_provenance import verify_execution_provenance
ROOT=Path(__file__).resolve().parents[2]
FIXTURE=ROOT/"fixtures"/"v2"/"golden"/"execution-provenance-vectors.json"
LOG_FIXTURE=ROOT/"fixtures"/"v2"/"golden"/"execution-checkpoint-vectors.json"
class ExecutionProvenanceTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.f=json.loads(FIXTURE.read_text(encoding="ascii"))
  cls.lf=json.loads(LOG_FIXTURE.read_text(encoding="ascii"))
  cls.log=b"".join(json.dumps(x,sort_keys=True,separators=(",",":")).encode("ascii")+b"\n" for x in cls.lf["valid_records"])
  cls.cp=json.dumps(cls.lf["valid_checkpoint"],sort_keys=True,separators=(",",":")).encode("ascii")
 def auth_bytes(self,a): return json.dumps(a,sort_keys=True,separators=(",",":")).encode("ascii")
 def verify(self,a=None,ap=None,cpin=None,allowed=None):
  return verify_execution_provenance(self.log,self.auth_bytes(a or self.f["valid_authorization"]),self.cp,
   trusted_authorizer_fingerprint=ap or self.f["trusted_authorizer_fingerprint"],
   trusted_checkpoint_fingerprint=cpin or self.f["trusted_checkpoint_fingerprint"],
   allowed_evaluator_versions=allowed if allowed is not None else self.f["allowed_evaluator_versions"])
 def test_valid_two_key_provenance(self):
  r=self.verify();self.assertEqual(r["record_count"],3)
  self.assertNotEqual(r["authorizer_fingerprint"],r["checkpoint_signer_fingerprint"])
 def test_shared_negative_vectors_exact_categories(self):
  for v in self.f["negative_vectors"]:
   a=copy.deepcopy(self.f["valid_authorization"]);ap=self.f["trusted_authorizer_fingerprint"];cpin=self.f["trusted_checkpoint_fingerprint"];allowed=self.f["allowed_evaluator_versions"]
   if v["operation"]=="tamper_authorization_signature":a["signature"]="0"*128
   elif v["operation"]=="wrong_authorizer_trust_pin":ap="sha256:"+"9"*64
   elif v["operation"]=="disallowed_evaluator":allowed=["contracta.v2.evaluator.v9"]
   elif v["operation"]=="checkpoint_trust_collides_with_authorizer":cpin=ap
   else:self.fail(v["operation"])
   with self.subTest(vector=v["id"]):
    with self.assertRaises(ExecutionLogError) as ctx:self.verify(a,ap,cpin,allowed)
    self.assertEqual(ctx.exception.code,v["expected_code"])
if __name__=="__main__":unittest.main()
