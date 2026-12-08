"""PID1 observations modeled explicitly; no units started."""
import sys,pathlib,os,time,unittest,copy
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import completion_profile as p
import capture_session as cs
import attestation_core as c
class Profile(unittest.TestCase):
 def setUp(self):
  self.b=cs.root_budget('a'*32);self.props={'Id':p.UNIT,'MainPID':os.getpid(),'User':'root','Group':'root','Type':'oneshot','NotifyAccess':'none','ProtectSystem':'strict','ProtectHome':'yes','WorkingDirectory':'/','Restart':'no','KillMode':'control-group','CapabilityBoundingSet':235,'AmbientCapabilities':0,'LimitNOFILE':64,'LimitNOFILESoft':64,'MemoryMax':256*1024*1024,'TasksMax':64,'TimeoutStopUSec':10000000,'ReadWritePaths':p.WRITE_PATHS,'NoExecPaths':p.NO_EXEC,'TimeoutStartUSec':100000000,'ExecMainStartTimestampMonotonic':time.monotonic_ns()//1000,'ControlGroup':'/system.slice/'+p.UNIT,'InvocationID':[1]*16,'UMask':0o77}
  for k in ('NoNewPrivileges','PrivateTmp','PrivateDevices','PrivateNetwork','ProtectKernelTunables','ProtectKernelModules','ProtectControlGroups','SendSIGKILL'):self.props[k]=True
  owner=lambda:':1.0';outer=self
  class Fake:
   def __init__(self,b):pass
   def owner(self):return owner()
   def call(self,*args):return '/org/freedesktop/systemd1/unit/finalizer'
   def scalar(self,value,kind):return value
   def prop(self,owner,path,interface,name,kind):return outer.props[name]
   def proc(self,*args):return ('0::/system.slice/'+p.UNIT+'\n').encode()
   def query(self,*args):return {'type':'(bas)','data':[True,['AF_UNIX']]}
  self.enterContext(patch.object(p,'Manager',Fake))
 def test_exact_profile_and_identity(self):p.verify(self.b);self.assertEqual(self.b.finalizer_identity['unit'],p.UNIT)
 def test_wrong_main_pid(self):
  self.props['MainPID']+=1
  with self.assertRaises(c.Reject):p.verify(self.b)
 def test_wrong_unit(self):
  self.props['Id']='other.service'
  with self.assertRaises(c.Reject):p.verify(self.b)
 def test_expanded_capabilities(self):
  self.props['CapabilityBoundingSet']=2**64-1
  with self.assertRaises(c.Reject):p.verify(self.b)
 def test_network_namespace_required(self):
  self.props['PrivateNetwork']=False
  with self.assertRaises(c.Reject):p.verify(self.b)
 def test_expanded_write_paths(self):
  self.props['ReadWritePaths']=[*p.WRITE_PATHS,'/etc']
  with self.assertRaises(c.Reject):p.verify(self.b)
 def test_timeout_extension(self):
  self.props['TimeoutStartUSec']=240000000
  with self.assertRaises(c.Reject):p.verify(self.b)
 def test_zero_invocation(self):
  self.props['InvocationID']=[0]*16
  with self.assertRaises(c.Reject):p.verify(self.b)
 def test_fixed_minimum_capability_profile(self):
  props=p.properties(self.b);self.assertEqual(props['CapabilityBoundingSet'],p.CAPABILITIES);self.assertIn('NoExecPaths',props);self.assertEqual(props['PrivateNetwork'],'yes');self.assertNotIn('CAP_SYS_ADMIN',props['CapabilityBoundingSet'])
 def test_expired_budget_blocks_profile(self):
  self.b.start-=241
  with self.assertRaises(c.Reject):p.properties(self.b)
if __name__=='__main__':unittest.main(verbosity=2)
