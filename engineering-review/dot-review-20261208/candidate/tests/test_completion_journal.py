"""Durable actual filesystem tests; root UID/GID constants mapped to fixture owner."""
import sys,pathlib,tempfile,os,json,unittest
from unittest.mock import patch
from dataclasses import replace
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import completion_journal as j
import workflow_common as w
import attestation_core as c
from operation_budget import OperationBudget
class Durable(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name);self.root.chmod(0o700);self.enterContext(patch.object(w,'DISPATCH_ROOT',self.root));self.enterContext(patch.object(j,'ROOT_UID',os.geteuid()));self.enterContext(patch.object(j,'ROOT_GID',os.getegid()));self.enterContext(patch.object(j.d,'AUTH_UID',os.geteuid()));self.enterContext(patch.object(j.d,'AUTH_GID',os.getegid()));self.op='a'*32;self.b=OperationBudget(self.op);original=j.d.validate
  self.enterContext(patch.object(j.d,'validate',side_effect=lambda fd,uid,gid,mode:original(fd,os.geteuid(),os.getegid(),mode)))
 def make(self):obj=j.Journal(self.op,self.b);self.addCleanup(obj.close);return obj
 def test_exact_complete_hash_chain(self):
  obj=self.make()
  for step in j.STEPS:obj.advance(step,{'synthetic':True})
  previous='0'*64
  for index,path in enumerate(sorted((self.root/self.op).glob('*.json'))):
   raw=path.read_bytes();row=json.loads(raw);self.assertEqual(row['previous_sha256'],previous);self.assertEqual(row['sequence'],index);previous=w.digest(raw)
 def test_concurrent_claim_rejected(self):
  self.make()
  with self.assertRaises(FileExistsError):j.Journal(self.op,OperationBudget(self.op))
 def test_restart_never_resumes(self):
  obj=self.make();obj.close()
  with self.assertRaises(FileExistsError):j.Journal(self.op,OperationBudget(self.op))
 def test_out_of_order_rejected(self):
  obj=self.make()
  with self.assertRaises(w.Stop):obj.advance('COMPLETE',{})
 def test_duplicate_step_rejected(self):
  obj=self.make();obj.advance(j.STEPS[0],{})
  with self.assertRaises(w.Stop):obj.advance(j.STEPS[0],{})
 def test_symlink_operation_rejected(self):
  (self.root/self.op).symlink_to(self.root)
  with self.assertRaises((FileExistsError,w.Stop,OSError)):self.make()
 def test_directory_substitution_rejected(self):
  obj=self.make();(self.root/self.op).rename(self.root/'retained');(self.root/self.op).mkdir(mode=0o700)
  with self.assertRaises(w.Stop):obj.advance(j.STEPS[0],{})
 def test_parent_substitution_rejected(self):
  obj=self.make();new=self.root/'other';new.mkdir(mode=0o700)
  with patch.object(w,'DISPATCH_ROOT',new):
   with self.assertRaises(w.Stop):obj.advance(j.STEPS[0],{})
 def test_fsync_failure_never_advances(self):
  obj=self.make();before=obj.index
  with patch.object(j.os,'fsync',side_effect=OSError('fixture fsync')):
   with self.assertRaises(OSError):obj.advance(j.STEPS[0],{})
  self.assertEqual(obj.index,before);self.assertTrue(obj.failed);self.assertTrue(list((self.root/self.op).glob('*.pending')))
 def test_rename_failure_preserves_pending(self):
  obj=self.make()
  with patch.object(j.d,'rename_noreplace',side_effect=OSError('fixture rename')):
   with self.assertRaises(OSError):obj.advance(j.STEPS[0],{})
  self.assertTrue(list((self.root/self.op).glob('*.pending')))
 def test_metadata_budget_failure_rejected(self):
  obj=self.make();self.b.charge('metadata',self.b.limits.metadata-self.b.used['metadata'])
  with self.assertRaises(c.Reject):obj.advance(j.STEPS[0],{})
 def test_duration_budget_failure_rejected(self):
  obj=self.make();self.b.start-=241
  with self.assertRaises(c.Reject):obj.advance(j.STEPS[0],{})
 def test_close_releases_descriptors(self):
  obj=self.make();obj.close();self.assertEqual(self.b.used['fds'],0)
 def test_operation_mismatch_before_guard(self):
  with self.assertRaises(w.Stop):j.Journal('b'*32,self.b)
  self.assertEqual(list(self.root.iterdir()),[])
 def test_complete_marker_anchor_verified(self):
  obj=self.make();report={'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','operation_id':self.op,'transport_execution_authorized':False}
  for step in j.STEPS:obj.advance(step,report if step=='COMPLETE' else {})
  final=obj.publish_complete(report);self.assertTrue(j.verify_complete(self.root/self.op,final))
 def test_uncertain_later_record_rejects_visible_marker(self):
  obj=self.make();report={'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','operation_id':self.op,'transport_execution_authorized':False}
  for step in j.STEPS:obj.advance(step,report if step=='COMPLETE' else {})
  final=obj.publish_complete(report);obj.write('HOLD',{'reason':'synthetic uncertainty'})
  with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,final)
 def test_complete_marker_cannot_precede_steps(self):
  obj=self.make()
  with self.assertRaises(w.Stop):obj.publish_complete({'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','transport_execution_authorized':False})
if __name__=='__main__':unittest.main(verbosity=2)
