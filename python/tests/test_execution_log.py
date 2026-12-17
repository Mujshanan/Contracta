from __future__ import annotations
import json, unittest
from pathlib import Path
from contracta_execution_log import ExecutionLogError, verify_execution_log
ROOT=Path(__file__).resolve().parents[2]
FIXTURE=ROOT/"fixtures"/"v2"/"golden"/"execution-log-vectors.json"
class ExecutionLogTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.fixture=json.loads(FIXTURE.read_text(encoding="ascii")); cls.records=cls.fixture["valid_records"]
 def encode(self, records):
  return b"".join(json.dumps(row,sort_keys=True,separators=(",",":")).encode("ascii")+b"\n" for row in records)
 def test_shared_valid_chain(self):
  closures=verify_execution_log(self.encode(self.records)); self.assertEqual(len(closures),3); self.assertEqual(closures[-1],self.records[-1]["closure_digest"])
 def test_shared_negative_vectors_exact_categories(self):
  for vector in self.fixture["negative_vectors"]:
   records=json.loads(json.dumps(self.records)); op=vector["operation"]
   if op=="reverse": records.reverse()
   elif op=="set_step_index_1_to_7": records[1]["step_index"]=7
   elif op=="alter_previous_link": records[1]["previous_closure_digest"]="sha256:"+"9"*64
   elif op=="alter_closure_digest": records[1]["closure_digest"]="sha256:"+"9"*64
   else: self.fail(f"unknown operation {op}")
   with self.subTest(vector=vector["id"]):
    with self.assertRaises(ExecutionLogError) as ctx: verify_execution_log(self.encode(records))
    self.assertEqual(ctx.exception.code,vector["expected_code"])
 def test_noncanonical_record_rejected(self):
  raw=self.encode(self.records).replace(b'"step_index":0',b'"step_index": 0',1)
  with self.assertRaises(ExecutionLogError) as ctx: verify_execution_log(raw)
  self.assertEqual(ctx.exception.code,"LOG_CANONICALIZATION")
if __name__=="__main__": unittest.main()
