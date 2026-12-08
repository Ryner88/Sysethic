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
 def completed(self):
  obj=self.make();report={'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','operation_id':self.op,'transport_execution_authorized':False}
  for step in j.STEPS:obj.advance(step,report if step=='COMPLETE' else {})
  return obj,obj.publish_complete(report)
 def test_changed_marker_content_rejected(self):
  obj,report=self.completed();(self.root/self.op/'complete.json').write_text('{}\n')
  with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,report)
 def test_report_substitution_rejected(self):
  obj,report=self.completed()
  with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,dict(report,extra='changed'))
 def test_marker_symlink_rejected(self):
  obj,report=self.completed();p=self.root/self.op/'complete.json';p.unlink();p.symlink_to(self.root/'victim')
  with self.assertRaises(OSError):j.verify_complete(self.root/self.op,report)
 def test_marker_permissions_rejected(self):
  obj,report=self.completed();(self.root/self.op/'complete.json').chmod(0o644)
  with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,report)
 def test_marker_hardlink_rejected(self):
  obj,report=self.completed();os.link(self.root/self.op/'complete.json',self.root/'extra')
  with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,report)
 def test_marker_oversize_rejected(self):
  obj,report=self.completed();(self.root/self.op/'complete.json').write_bytes(b' '* (1024*1024+1))
  with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,report)
 def test_record_fsync_failure_rejects_acceptance(self):
  obj,report=self.completed()
  with patch.object(j.os,'fsync',side_effect=OSError('synthetic sync failure')):
   with self.assertRaises(OSError):j.verify_complete(self.root/self.op,report)
 def test_directory_fsync_failure_rejects_acceptance(self):
  obj,report=self.completed();original=j.os.fsync
  def sync(fd):
   if j.stat.S_ISDIR(os.fstat(fd).st_mode):raise OSError('synthetic directory sync failure')
   return original(fd)
  with patch.object(j.os,'fsync',side_effect=sync):
   with self.assertRaises(OSError):j.verify_complete(self.root/self.op,report)
 def test_verifier_syncs_records_and_both_directories(self):
  obj,report=self.completed();original=j.os.fsync
  with patch.object(j.os,'fsync',wraps=original) as sync:
   self.assertTrue(j.verify_complete(self.root/self.op,report));self.assertEqual(sync.call_count,len(j.STEPS)+4)
 def test_namespace_mutation_at_sync_rejected(self):
  obj,report=self.completed();original=j.os.fsync
  def sync(fd):
   result=original(fd)
   if j.stat.S_ISDIR(os.fstat(fd).st_mode):(self.root/self.op/'uncertain').write_text('changed')
   return result
  with patch.object(j.os,'fsync',side_effect=sync):
   with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,report)
 def test_marker_mutation_at_sync_rejected(self):
  obj,report=self.completed();original=j.os.fsync
  def sync(fd):
   result=original(fd)
   if j.stat.S_ISDIR(os.fstat(fd).st_mode):(self.root/self.op/'complete.json').write_text('{}\n')
   return result
  with patch.object(j.os,'fsync',side_effect=sync):
   with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,report)
 def test_parent_sync_failure_rejected(self):
  obj,report=self.completed();original=j.os.fsync;parent=os.stat(self.root)
  def sync(fd):
   if j.d.identity(os.fstat(fd))==j.d.identity(parent):raise OSError('synthetic parent sync failure')
   return original(fd)
  with patch.object(j.os,'fsync',side_effect=sync):
   with self.assertRaises(OSError):j.verify_complete(self.root/self.op,report)
 def test_truncated_marker_rejected(self):
  obj,report=self.completed();(self.root/self.op/'complete.json').write_bytes(b'{')
  with self.assertRaises(w.Stop):j.verify_complete(self.root/self.op,report)
 def test_post_rename_process_exit_requires_reader_sync(self):
  obj=self.make();report={'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','operation_id':self.op,'transport_execution_authorized':False}
  for step in j.STEPS:obj.advance(step,report if step=='COMPLETE' else {})
  pid=os.fork()
  if pid==0:
   def interrupted(src,name,dst,target):
    os.rename(name,target,src_dir_fd=src,dst_dir_fd=dst);os._exit(72)
   with patch.object(j.d,'rename_noreplace',side_effect=interrupted):obj.publish_complete(report)
   os._exit(73)
  _,status=os.waitpid(pid,0);self.assertEqual(os.waitstatus_to_exitcode(status),72)
  final=json.loads((self.root/self.op/'complete.json').read_bytes());original=j.os.fsync
  with patch.object(j.os,'fsync',wraps=original) as sync:
   self.assertTrue(j.verify_complete(self.root/self.op,final));self.assertEqual(sync.call_count,len(j.STEPS)+4)
  with self.assertRaises(FileExistsError):j.Journal(self.op,OperationBudget(self.op))
if __name__=='__main__':unittest.main(verbosity=2)
