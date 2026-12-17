from __future__ import annotations
import copy,json,unittest
from pathlib import Path
from contracta_execution_log import ExecutionLogError
from contracta_execution_sources import verify_execution_provenance_with_sources,verify_source_attestation
ROOT=Path(__file__).resolve().parents[2]
FIXTURE=ROOT/"fixtures"/"v2"/"golden"/"execution-source-attestation-vectors.json"
class SourceAttestationTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls): cls.f=json.loads(FIXTURE.read_text(encoding="ascii"))
 def encode(self,x): return json.dumps(x,sort_keys=True,separators=(",",":")).encode("ascii")
 def run_verify(self,a=None,policies=None,now=None,consumed=()):
  f=self.f
  return verify_execution_provenance_with_sources(
   self.encode(f["valid_record"])+b"\n",self.encode(f["valid_authorization"]),self.encode(f["valid_checkpoint"]),
   [self.encode(a or f["valid_attestation"])],
   trusted_authorizer_fingerprint=f["trusted_authorizer_fingerprint"],
   trusted_checkpoint_fingerprint=f["trusted_checkpoint_fingerprint"],
   allowed_evaluator_versions=f["allowed_evaluator_versions"],
   trusted_source_policies=policies or f["trusted_source_policies"],
   now_unix=now if now is not None else f["now_unix"],consumed_nonces=consumed)
 def test_valid_source_attestation_and_bundle(self):
  r=self.run_verify();self.assertEqual(r["source_count"],1)
  self.assertEqual(r["evidence_digest"],self.f["evidence_digest"])
  self.assertEqual(r["source_attestation_digests"],[self.f["attestation_digest"]])
 def test_duplicate_source_policy_ids_fail_closed(self):
  policies=copy.deepcopy(self.f["trusted_source_policies"])
  policies.append(copy.deepcopy(policies[0]))
  with self.assertRaises(ExecutionLogError) as ctx:self.run_verify(policies=policies)
  self.assertEqual(ctx.exception.code,"SOURCE_POLICY")
 def test_shared_negative_vectors_exact_categories(self):
  for v in self.f["negative_vectors"]:
   a=copy.deepcopy(self.f["valid_attestation"]);p=copy.deepcopy(self.f["trusted_source_policies"]);now=self.f["now_unix"];consumed=[]
   op=v["operation"]
   if op=="tamper_signature":a["signature"]="0"*128
   elif op=="wrong_source_pin":p[0]["fingerprint"]="sha256:"+"9"*64
   elif op=="expired_measurement":p[0]["max_age_seconds"]=1
   elif op=="future_measurement":now=a["measured_at_unix"]-p[0]["future_skew_seconds"]-1
   elif op=="unknown_calibration":p[0]["allowed_calibration_digests"]=[]
   elif op=="unknown_unit":p[0]["quantities"]["displacement"]=["m"]
   elif op=="replay_nonce":consumed=[a["nonce"]]
   elif op=="max_age_bool":p[0]["max_age_seconds"]=True
   elif op=="max_age_float":p[0]["max_age_seconds"]=1.0
   elif op=="max_age_overflow":p[0]["max_age_seconds"]=1<<63
   elif op=="future_skew_negative":p[0]["future_skew_seconds"]=-1
   elif op=="future_skew_string":p[0]["future_skew_seconds"]="60"
   elif op=="measured_at_bool":a["measured_at_unix"]=True
   elif op=="measured_at_float":a["measured_at_unix"]=1.0
   elif op=="measured_at_negative":a["measured_at_unix"]=-1
   elif op=="measured_at_overflow":a["measured_at_unix"]=1<<63
   elif op=="negative_now":now=-1
   else:self.fail(op)
   with self.subTest(vector=v["id"]):
    with self.assertRaises(ExecutionLogError) as ctx:self.run_verify(a,p,now,consumed)
    self.assertEqual(ctx.exception.code,v["expected_code"])
if __name__=="__main__":unittest.main()
