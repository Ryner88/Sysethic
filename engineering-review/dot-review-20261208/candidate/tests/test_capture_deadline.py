"""Independent deadline failure-injection probes, synthetic native backup only."""
import pathlib,sys,tempfile,os,types,unittest,time
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components')]
import capture_adapter as a
import attestation_core as c
from operation_budget import OperationBudget
class Deadlines(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-deadline-probe-');self.addCleanup(self.tmp.cleanup);self.path=pathlib.Path(self.tmp.name)/'synthetic-source';self.path.write_bytes(b'data');self.fd=os.open(self.path,os.O_RDONLY);self.addCleanup(os.close,self.fd);self.b=OperationBudget('1'*32);self.steps=[];self.expired=False
  def check():
   self.b.check()
   if self.expired:raise c.Reject('synthetic_authorization_expired')
  self.view=types.SimpleNamespace(b=self.b,check=check);self.identity=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode&0o7777);self.guard=types.SimpleNamespace(backups=0,view=self.view,identity=self.identity,expected={'path':str(self.path)});self.action=lambda cb:cb(0,2,3)
  outer=self
  class Native:
   calls=0
   def backup(self,dest,**kwargs):
    self.calls+=1;outer.steps.append(('parameters',kwargs['pages'],kwargs['sleep']));return outer.action(kwargs['progress'])
  self.native=Native();self.connection=a.BoundSourceConnection(self.native,self.guard,self.fd,self.identity(os.fstat(self.fd)))
 def backup(self,progress=None):return self.connection.backup(None,pages=256,progress=progress or (lambda *args:self.steps.append(args)),sleep=0.1)
 def test_absolute_deadline_can_only_reduce(self):
  old=self.b.deadline_ns;self.b.restrict_deadline_ns(old-1000000000)
  with self.assertRaisesRegex(c.Reject,'deadline_extension'):self.b.restrict_deadline_ns(old)
 def test_expired_absolute_deadline_rejected(self):
  with self.assertRaisesRegex(c.Reject,'absolute_deadline'):self.b.restrict_deadline_ns(time.monotonic_ns()-1)
 def test_original_expired_before_native_probe_rejected(self):
  self.b.start-=241
  with self.assertRaises(c.Reject):self.backup()
  self.assertEqual(self.native.calls,0);self.assertEqual(self.guard.backups,0)
 def test_expiry_during_native_progress_rejected(self):
  def expire(cb):self.b.start-=241;cb(0,1,3);self.steps.append('continued')
  self.action=expire
  with self.assertRaises(c.Reject):self.backup()
  self.assertNotIn('continued',self.steps);self.assertEqual(self.native.calls,1)
 def test_authorization_expiry_during_progress_rejected(self):
  def expire(cb):self.expired=True;cb(0,1,3)
  self.action=expire
  with self.assertRaisesRegex(c.Reject,'authorization_expired'):self.backup()
 def test_budget_checked_after_original_callback(self):
  def callback(*args):self.b.start-=241
  with self.assertRaises(c.Reject):self.backup(callback)
 def test_budget_checked_after_native_return_without_callback(self):
  def expire(cb):self.b.start-=241
  self.action=expire
  with self.assertRaises(c.Reject):self.backup()
 def test_original_callback_and_parameters_preserved(self):
  self.backup();self.assertEqual(self.steps,[('parameters',256,0.1),(0,2,3)]);self.assertEqual(self.native.calls,1)
 def test_original_callback_exception_not_swallowed(self):
  def failed(*args):raise ValueError('original callback failure')
  with self.assertRaisesRegex(ValueError,'original callback failure'):self.backup(failed)
 def test_no_second_native_backup_after_progress_failure(self):
  def expire(cb):self.expired=True;cb(0,1,3)
  self.action=expire
  with self.assertRaises(c.Reject):self.backup()
  with self.assertRaises(a.inventory.InventoryError):self.backup()
  self.assertEqual(self.native.calls,1)
if __name__=='__main__':unittest.main(verbosity=2)
