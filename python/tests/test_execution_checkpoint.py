from __future__ import annotations
import copy, json, unittest
from pathlib import Path
from contracta_execution_log import ExecutionLogError
from contracta_execution_checkpoint import verify_execution_checkpoint
ROOT=Path(__file__).resolve().parents[2]
FIXTURE=ROOT/"fixtures"/"v2"/"golden"/"execution-checkpoint-vectors.json"
class ExecutionCheckpointTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.fixture=json.loads(FIXTURE.read_text(encoding="ascii"))
  cls.log=json.dumps(cls.fixture["valid_records"],sort_keys=True,separators=(",",":"))
  cls.log=b"".join(json.dumps(x,sort_keys=True,separators=(",",":")).encode("ascii")+b"\n" for x in cls.fixture["valid_records"])
  cls.checkpoint=cls.fixture["valid_checkpoint"]
  cls.pin=cls.fixture["trusted_fingerprint"]
 def encode_checkpoint(self, cp):
  return json.dumps(cp,sort_keys=True,separators=(",",":")).encode("ascii")
 def test_valid_signed_terminal_checkpoint(self):
  result=verify_execution_checkpoint(self.log,self.encode_checkpoint(self.checkpoint),self.pin)
  self.assertEqual(result["record_count"],3)
  self.assertEqual(result["final_closure_digest"],self.fixture["valid_records"][-1]["closure_digest"])
 def test_shared_negative_vectors_exact_categories(self):
  for vector in self.fixture["negative_vectors"]:
   log=self.log; cp=copy.deepcopy(self.checkpoint); pin=self.pin
   op=vector["operation"]
   if op=="truncate_log": log=b"".join(json.dumps(x,sort_keys=True,separators=(",",":")).encode()+b"\n" for x in self.fixture["valid_records"][:-1])
   elif op=="tamper_checkpoint_signature": cp["signature"]="0"*128
   elif op=="wrong_external_trust_pin": pin="sha256:"+"9"*64
   elif op=="alter_checkpoint_record_count": cp["record_count"]=2
   elif op=="replay_checkpoint_on_other_run": cp["run_id"]="run_other"
   elif op=="alter_checkpoint_final_closure": cp["final_closure_digest"]="sha256:"+"9"*64
   else: self.fail(f"unknown operation: {op}")
   with self.subTest(vector=vector["id"]):
    with self.assertRaises(ExecutionLogError) as ctx: verify_execution_checkpoint(log,self.encode_checkpoint(cp),pin)
    self.assertEqual(ctx.exception.code,vector["expected_code"])
 def test_noncanonical_checkpoint_rejected(self):
  raw=self.encode_checkpoint(self.checkpoint).replace(b',"record_count":3',b', "record_count":3')
  with self.assertRaises(ExecutionLogError) as ctx: verify_execution_checkpoint(self.log,raw,self.pin)
  self.assertEqual(ctx.exception.code,"CHECKPOINT_CANONICALIZATION")
if __name__=="__main__": unittest.main()
