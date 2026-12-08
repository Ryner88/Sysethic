"""Synthetic PID1 observations; pidfd and self-process fdinfo are real."""
import pathlib,sys,os,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import startup_bridge as b
import attestation_core as c
from operation_budget import OperationBudget
class Identity(unittest.TestCase):
 def setUp(self):
  self.b=OperationBudget('1'*32);self.props={'Id':b.BROKER,'User':'root','Group':'root','ProtectSystem':'strict','Restart':'no','KillMode':'control-group','NotifyAccess':'none','MainPID':os.getpid(),'ActiveState':'active','NoNewPrivileges':True,'CapabilityBoundingSet':0,'AmbientCapabilities':0,'ReadWritePaths':[b.authority.STORAGE,b.SOCKET_ROOT],'ControlGroup':'/system.slice/'+b.BROKER,'InvocationID':[1]*16}
  self.owner=[':1.0',':1.0'];self.group=b'0::/system.slice/'+b.BROKER.encode()+b'\n'
 def check(self):
  original=b.Manager.proc
  def proc(manager,pid,name,limit=8192):
   if name=='cgroup':return self.group
   return original(manager,pid,name,limit)
  with patch.object(b.Manager,'owner',side_effect=self.owner),patch.object(b.Manager,'call',return_value={'type':'o','data':['/org/freedesktop/systemd1/unit/fixed']}),patch.object(b.Manager,'prop',side_effect=lambda owner,path,interface,name,kind:self.props[name]),patch.object(b.Manager,'proc',proc):return b._broker_pid(os.getpid(),self.b)
 def test_exact_identity(self):self.assertEqual(self.check()['pid'],os.getpid());self.assertEqual(self.b.used['fds'],0)
 def test_wrong_unit(self):
  self.props['Id']='other.service'
  with self.assertRaises(c.Reject):self.check()
 def test_wrong_main_pid(self):
  self.props['MainPID']+=1
  with self.assertRaises(c.Reject):self.check()
 def test_wrong_cgroup(self):
  self.group=b'0::/wrong\n'
  with self.assertRaises(c.Reject):self.check()
 def test_changed_manager_owner(self):
  self.owner=[':1.0',':1.1']
  with self.assertRaises(c.Reject):self.check()
 def test_capability_expansion(self):
  self.props['CapabilityBoundingSet']=1
  with self.assertRaises(c.Reject):self.check()
 def test_write_path_expansion(self):
  self.props['ReadWritePaths'].append('/opt/saaoe')
  with self.assertRaises(c.Reject):self.check()
 def test_notification_extension(self):
  self.props['NotifyAccess']='all'
  with self.assertRaises(c.Reject):self.check()
 def test_restart_policy(self):
  self.props['Restart']='always'
  with self.assertRaises(c.Reject):self.check()
 def test_empty_invocation(self):
  self.props['InvocationID']=[0]*16
  with self.assertRaises(c.Reject):self.check()
if __name__=='__main__':unittest.main(verbosity=2)
