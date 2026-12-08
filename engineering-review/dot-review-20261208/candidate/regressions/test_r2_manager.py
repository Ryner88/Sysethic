"""Synthetic manager/kernel observations; no system bus or unit is contacted."""
import copy,os,pathlib,sys,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'components'))
import attestation_core as c
from operation_budget import OperationBudget
from manager_identity import Manager
class ManagerTests(unittest.TestCase):
 def setUp(self):
  self.b=OperationBudget('1'*32);self.m=Manager(self.b);self.e={'pid':4242,'uid':996,'gid':987,'start_ticks':1234,'unit':'saaoe-qualification-capture.service','invocation_id':'a'*32,'cgroup':'/system.slice/saaoe-qualification-capture.service','job_id':1,'job_path':'/org/freedesktop/systemd1/job/1'};self.peer=(4242,996,987);self.path='/org/freedesktop/systemd1/unit/test';self.props={'Id':self.e['unit'],'ControlGroup':self.e['cgroup'],'InvocationID':list(bytes.fromhex(self.e['invocation_id'])),'MainPID':4242,'User':'saaoe','Group':'saaoe','ActiveState':'activating','Job':[1,self.e['job_path']]};self.owners=[':1.0',':1.0'];self.proc={('stat'):b'4242 (name with ) parens) '+b'S '+b'0 '*18+b'1234\n','status':b'Uid:\t996\t996\t996\t996\nGid:\t987\t987\t987\t987\n','cgroup':b'0::'+self.e['cgroup'].encode()+b'\n'}
 def verify(self):
  def proc(pid,name,limit=8192):
   self.b.charge('metadata',limit)
   if name.startswith('fdinfo/'):return b'Pid:\t4242\n'
   return self.proc[name]
  with patch.object(self.m,'owner',side_effect=self.owners),patch.object(self.m,'call',return_value={'type':'o','data':[self.path]}),patch.object(self.m,'prop',side_effect=lambda owner,path,interface,name,t:self.props[name]),patch.object(self.m,'proc',side_effect=proc),patch('manager_identity.select.poll') as poll:
   poll.return_value.poll.return_value=[];return self.m.verify(self.peer,self.e,7)
 def test_exact(self):self.assertTrue(self.verify())
 def test_environment_forgery_irrelevant(self):
  with patch.dict(os.environ,{'INVOCATION_ID':'f'*32,'UNIT':'evil.service','DBUS_SYSTEM_BUS_ADDRESS':'unix:path=/tmp/evil'}):self.assertTrue(self.verify())
 def test_wrong_uid(self):
  self.peer=(4242,1000,987)
  with self.assertRaises(c.Reject):self.verify()
 def test_wrong_pid(self):
  self.peer=(4243,996,987)
  with self.assertRaises(c.Reject):self.verify()
 def test_wrong_start(self):
  self.e['start_ticks']=1235
  with self.assertRaises(c.Reject):self.verify()
 def test_wrong_cgroup(self):
  self.proc['cgroup']=b'0::/user.slice/evil\n'
  with self.assertRaises(c.Reject):self.verify()
 def test_wrong_unit(self):
  self.props['Id']='forged.service'
  with self.assertRaises(c.Reject):self.verify()
 def test_wrong_invocation(self):
  self.props['InvocationID']=[0]*16
  with self.assertRaises(c.Reject):self.verify()
 def test_wrong_job(self):
  self.props['Job']=[2,'/org/freedesktop/systemd1/job/2']
  with self.assertRaises(c.Reject):self.verify()
 def test_manager_changed(self):
  self.owners=[':1.0',':1.1']
  with self.assertRaises(c.Reject):self.verify()
 def test_invalid_unit_object(self):
  self.path='/untrusted/object'
  with self.assertRaises(c.Reject):self.verify()
 def test_wrong_mainpid(self):
  self.props['MainPID']=9000
  with self.assertRaises(c.Reject):self.verify()
 def test_stopped(self):
  self.props['ActiveState']='inactive'
  with self.assertRaises(c.Reject):self.verify()
 def test_identity_transition(self):
  self.proc['status']=b'Uid:\t996\t0\t996\t996\nGid:\t987\t987\t987\t987\n'
  with self.assertRaises(c.Reject):self.verify()
 def test_bus_owner_not_root(self):
  with patch.object(self.m,'call',side_effect=[{'type':'s','data':[':1.0']},{'type':'u','data':[1000]}]):
   with self.assertRaises(c.Reject):self.m.owner()
 def test_bus_owner_not_pid1(self):
  with patch.object(self.m,'call',side_effect=[{'type':'s','data':[':1.0']},{'type':'u','data':[0]},{'type':'u','data':[99]}]):
   with self.assertRaises(c.Reject):self.m.owner()
if __name__=='__main__':unittest.main(verbosity=2)
