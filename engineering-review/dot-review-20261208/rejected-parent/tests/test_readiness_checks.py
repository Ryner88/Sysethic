import sys,pathlib,unittest,hashlib
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import readiness_checks as r
import workflow_common as w
class Admission(unittest.TestCase):
 def values(self,**kw):
  data={'database_bytes':1765376,'wal_bytes':0,'release_member_bytes':500000,'available_bytes':4700000000,'total_filesystem_bytes':19987714050,'available_inodes':100000};data.update(kw);return r.capacity(**data)
 def test_capacity_includes_verification_copy(self):
  x=self.values();self.assertTrue(x['storage_pass']);self.assertTrue(x['content_budget_pass']);self.assertGreater(x['maximum_working_allocation_bytes'],16*1765376+64*1024**2)
 def test_exact_capacity_boundary(self):
  required=self.values()['required_available_bytes'];self.assertTrue(self.values(available_bytes=required)['storage_pass']);self.assertFalse(self.values(available_bytes=required-1)['storage_pass'])
 def test_inode_shortage(self):self.assertFalse(self.values(available_inodes=1151)['storage_pass'])
 def test_content_growth_fails_closed(self):self.assertFalse(self.values(database_bytes=64*1024*1024)['content_budget_pass'])
 def test_negative_measurement_rejected(self):
  with self.assertRaises(w.Stop):self.values(wal_bytes=-1)
 def test_restore_allocation_not_silently_assumed(self):self.assertFalse(self.values()['restore_storage_included'])
 def test_actual_pinned_release_allowlist_without_execution(self):
  raw=(P/'test-fixtures/saaoe_recovery.py').read_bytes();result=r.release_allowlist(raw,'78af78eaadbbe22fbb57d106c69492af66b3026b588c7913e30ba3306b001ae7');self.assertEqual(len(result),36);self.assertIn('web/saaoe_api.py',result)
 def test_unsupported_execution_expression_rejected(self):
  raw=b"RELEASE_PATHS = {open('/must-not-be-read').read()}\n"
  with patch('builtins.open',side_effect=AssertionError('must not execute')):
   with self.assertRaises(w.Stop):r.release_allowlist(raw,hashlib.sha256(raw).hexdigest())
 def test_path_traversal_rejected(self):
  raw=b"RELEASE_PATHS = {'../escape'}\n"
  with self.assertRaises(w.Stop):r.release_allowlist(raw,hashlib.sha256(raw).hexdigest())
 def test_changed_source_pin_rejected(self):
  with self.assertRaises(w.Stop):r.release_allowlist(b'RELEASE_PATHS = set()','0'*64)
if __name__=='__main__':unittest.main(verbosity=2)
