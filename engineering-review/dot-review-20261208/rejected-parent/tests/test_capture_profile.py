"""Static/property fixtures and actual trusted interpreter image; no unit starts."""
import pathlib,sys,unittest,copy,time
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components')]
import capture_profile as p
import attestation_core as c
from operation_budget import OperationBudget
OP='1'*32
class Fake:
 def __init__(self):
  self.values={'NoNewPrivileges':True,'PrivateTmp':True,'PrivateDevices':True,'PrivateNetwork':True,'ProtectKernelTunables':True,'ProtectKernelModules':True,'ProtectControlGroups':True,'SendSIGKILL':True,'ProtectSystem':'strict','ProtectHome':'yes','WorkingDirectory':'/','Restart':'no','KillMode':'control-group','Type':'oneshot','NotifyAccess':'none','CapabilityBoundingSet':0,'AmbientCapabilities':0,'LimitNOFILE':64,'LimitNOFILESoft':64,'MemoryMax':128*1024*1024,'TasksMax':64,'ExecMainStartTimestampMonotonic':time.monotonic_ns()//1000-1000000,'TimeoutStartUSec':230000000,'TimeoutStopUSec':10000000,'ReadWritePaths':[p.ROOT+'/.qualification-'+OP+'/capture'],'UMask':0o77,'InaccessiblePaths':['/opt/saaoe/.env','/var/lib/saaoe-offhost'],'NoExecPaths':['/opt/saaoe','/var/lib/saaoe-backups']};self.families={'type':'(bas)','data':[True,['AF_UNIX']]}
 def prop(self,owner,path,interface,name,kind):return self.values[name]
 def query(self,args):return self.families
class Profiles(unittest.TestCase):
 def setUp(self):self.manager=Fake();self.b=OperationBudget(OP)
 def verify(self):p.verify(self.manager,':1.0','/unit',OP,budget=self.b)
 def test_exact_profile(self):self.verify()
 def test_oversized_fd_limit(self):
  self.manager.values['LimitNOFILE']=65
  with self.assertRaises(c.Reject):self.verify()
 def test_wrong_output_root(self):
  self.manager.values['ReadWritePaths']=['/var/lib/saaoe-backups']
  with self.assertRaises(c.Reject):self.verify()
 def test_cross_operation_output(self):
  self.manager.values['ReadWritePaths']=[p.ROOT+'/.qualification-'+('2'*32)+'/capture']
  with self.assertRaises(c.Reject):self.verify()
 def test_capability_expansion(self):
  self.manager.values['CapabilityBoundingSet']=1
  with self.assertRaises(c.Reject):self.verify()
 def test_missing_no_new_privileges(self):
  self.manager.values['NoNewPrivileges']=False
  with self.assertRaises(c.Reject):self.verify()
 def test_network_family_expansion(self):
  self.manager.families['data'][1].append('AF_INET')
  with self.assertRaises(c.Reject):self.verify()
 def test_family_blacklist_not_allowlist(self):
  self.manager.families['data'][0]=False
  with self.assertRaises(c.Reject):self.verify()
 def test_missing_noexec(self):
  self.manager.values['NoExecPaths']=[]
  with self.assertRaises(c.Reject):self.verify()
 def test_timeout_expansion(self):
  self.manager.values['TimeoutStartUSec']=241000000
  with self.assertRaises(c.Reject):self.verify()
 def test_permissive_umask(self):
  self.manager.values['UMask']=0o22
  with self.assertRaises(c.Reject):self.verify()
 def test_untrusted_operation_string(self):
  with self.assertRaises(c.Reject):p.properties('../other')
 def test_later_unit_start_cannot_extend_absolute_deadline(self):
  self.b.start-=30
  with self.assertRaisesRegex(c.Reject,'absolute_deadline'):self.verify()
 def test_notify_extension_disallowed(self):
  self.manager.values['NotifyAccess']='all'
  with self.assertRaises(c.Reject):self.verify()
 def test_profile_factory_subtracts_elapsed_and_startup(self):
  self.b.start-=40;value=p.properties(OP,budget=self.b)['TimeoutStartSec'];self.assertTrue(value.endswith('us'));self.assertLessEqual(int(value[:-2]),170000000)
 def test_profile_factory_refuses_exhausted_launch_window(self):
  self.b.start-=211
  with self.assertRaisesRegex(c.Reject,'insufficient_launch_budget'):p.properties(OP,budget=self.b)
 def test_stop_grace_cannot_extend_absolute_deadline(self):
  self.manager.values['ExecMainStartTimestampMonotonic']=int(self.b.start*1000000)
  self.manager.values['TimeoutStartUSec']=235000000
  with self.assertRaisesRegex(c.Reject,'absolute_deadline'):self.verify()
 def test_actual_trusted_runtime_image(self):
  b=OperationBudget(OP);p.verify_runtime_image(b);self.assertEqual(b.used['fds'],0)
 def test_changed_runtime_hash(self):
  with patch.object(p.legacy,'PYTHON_SHA256','0'*64):
   with self.assertRaisesRegex(c.Reject,'hash_changed'):p.verify_runtime_image(OperationBudget(OP))
 def test_service_writable_python_path_rejected(self):
  with patch.object(p.legacy,'PYTHON','/opt/saaoe/venv/bin/python'):
   with self.assertRaisesRegex(c.Reject,'runtime_isolation'):p.verify_runtime_image(OperationBudget(OP))
 def test_credentials_must_be_hidden(self):
  self.manager.values['InaccessiblePaths']=[]
  with self.assertRaises(c.Reject):self.verify()
if __name__=='__main__':unittest.main(verbosity=2)
