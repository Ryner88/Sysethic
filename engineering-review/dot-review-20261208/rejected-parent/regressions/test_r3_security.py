import copy,datetime,math,os,pathlib,stat,sys,unittest
from dataclasses import replace
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_r2_integration as fixture
import attestation_core as c
import attestation_integration as i
from operation_budget import OperationBudget
class Repairs(unittest.TestCase):
 def setUp(self):self.f=fixture.Integration('test_publish');self.f.setUp();self.addCleanup(self.f.doCleanups);self.addCleanup(self.f.tearDown)
 def verify(self,profile=None,hook=None):
  f=self.f
  with f.b.session('preflight'):
   return c.Verifier(str(f.repo),f.doc['records'],link_policy={},budget=f.b,expected_location=profile or i.location.APPROVED_LOCATION,hook=hook).verify()
 def test_fixture_identity_acceptance(self):
  with self.f.fixture_location():self.assertEqual(self.verify()['records'],1)
 def test_wrong_device_rejected_before_read(self):
  with self.f.fixture_location():
   with self.assertRaises(c.Reject):self.verify(replace(i.location.APPROVED_LOCATION,device=0))
   self.assertEqual(self.f.b.used['content'],0)
 def test_wrong_inode_rejected_before_read(self):
  with self.f.fixture_location():
   with self.assertRaises(c.Reject):self.verify(replace(i.location.APPROVED_LOCATION,inode=0))
   self.assertEqual(self.f.b.used['content'],0)
 def test_wrong_owner_rejected(self):
  with self.f.fixture_location():
   with self.assertRaises(c.Reject):self.verify(replace(i.location.APPROVED_LOCATION,uid=os.getuid()+1))
 def test_wrong_group_rejected(self):
  with self.f.fixture_location():
   with self.assertRaises(c.Reject):self.verify(replace(i.location.APPROVED_LOCATION,gid=os.getgid()+1))
 def test_wrong_mode_rejected(self):
  with self.f.fixture_location():
   with self.assertRaises(c.Reject):self.verify(replace(i.location.APPROVED_LOCATION,mode=0o777))
 def test_wrong_parent_identity_rejected(self):
  with self.f.fixture_location():
   p=i.location.APPROVED_LOCATION;parents=list(p.parents);parents[-1]=(0,0,0,0,0)
   with self.assertRaises(c.Reject):self.verify(replace(p,parents=tuple(parents)))
 def test_parent_profile_cannot_be_omitted(self):
  with self.f.fixture_location():
   with self.assertRaises(c.Reject):self.verify(replace(i.location.APPROVED_LOCATION,parents=()))
 def test_symlink_root_not_followed(self):
  f=self.f
  with f.fixture_location():
   f.repo.rename(f.root/'old');os.symlink(f.root/'old',f.repo)
   with self.assertRaises(OSError):self.verify()
 def test_root_directory_replacement_detected(self):
  f=self.f
  with f.fixture_location():
   done=[]
   def hook(phase,name):
    if phase=='after_file' and not done:done.append(True);f.repo.rename(f.root/'old');f.repo.mkdir()
   with self.assertRaises(c.Reject):self.verify(hook=hook)
 def test_alias_spelling_rejected(self):
  p=i.location.APPROVED_LOCATION;d={'deployment':{'root':p.path}}
  for value in (p.path+'/',p.path+'/..',p.path.replace('/opt/','//opt/'),'/tmp/clone'):
   with self.assertRaises(c.Reject):p.requested(value,d)
 def test_policy_path_disagreement_rejected(self):
  p=i.location.APPROVED_LOCATION
  with self.assertRaises(c.Reject):p.requested('/tmp/clone',{'deployment':{'root':'/tmp/clone'}})
 def test_mismatch_does_not_consume_capture(self):
  f=self.f;f.publish();v=f.v2();v['service_invocation_id']='f'*32;a,h=f.auth('capture-with-existing-attestation-only',capture_authorization=v)
  with self.assertRaises(c.Reject):f.w.capture_preflight(fixture.OP,h)
  self.assertFalse((f.storage/(fixture.OP+'.capture-with-existing-attestation-only.consumed.json')).exists())
 def test_missing_source_invocation_rejected(self):
  f=self.f;f.publish();v=f.v2();del v['service_invocation_id'];a,h=f.auth('capture-with-existing-attestation-only',capture_authorization=v)
  with self.assertRaises(i.legacy.w.Stop):f.w.capture_preflight(fixture.OP,h)
 def test_stale_source_rejected(self):
  f=self.f;f.publish();v=f.v2();v['source_binding_verified_at_utc']=(fixture.NOW-datetime.timedelta(seconds=61)).isoformat();a,h=f.auth('capture-with-existing-attestation-only',capture_authorization=v)
  with self.assertRaises(i.legacy.w.Stop):f.w.capture_preflight(fixture.OP,h)
 def test_future_source_rejected(self):
  f=self.f;f.publish();v=f.v2();v['source_binding_verified_at_utc']=(fixture.NOW+datetime.timedelta(seconds=1)).isoformat();a,h=f.auth('capture-with-existing-attestation-only',capture_authorization=v)
  with self.assertRaises(i.legacy.w.Stop):f.w.capture_preflight(fixture.OP,h)
 def test_capture_replay_rejected(self):
  f=self.f
  with f.fixture_location():
   f.publish();a,h=f.auth('capture-with-existing-attestation-only',capture_authorization=f.v2());f.w.capture_preflight(fixture.OP,h)
   with self.assertRaises(c.Reject):f.w.capture_preflight(fixture.OP,h)
 def test_cross_operation_source_rejected(self):
  f=self.f;f.publish();v=f.v2();v['operation_id']='2'*32;a,h=f.auth('capture-with-existing-attestation-only',capture_authorization=v)
  with self.assertRaises(c.Reject):f.w.capture_preflight(fixture.OP,h)
 def test_capture_directory_mismatch_rejected(self):
  f=self.f
  with f.fixture_location():
   f.publish();a,h=f.auth('capture-with-existing-attestation-only',capture_authorization=f.v2())
   with patch.object(i.location,'APPROVED_LOCATION',replace(i.location.APPROVED_LOCATION,inode=0)):
    with self.assertRaises(c.Reject):f.w.capture_preflight(fixture.OP,h)
   self.assertFalse((f.storage/(fixture.OP+'.capture-with-existing-attestation-only.consumed.json')).exists())
 def test_descriptor_override_capped(self):self.assertEqual(OperationBudget(fixture.OP,limits=replace(c.Limits(),fds=100000)).limits.fds,64)
 def test_duration_override_capped(self):self.assertEqual(OperationBudget(fixture.OP,limits=replace(c.Limits(),seconds=100000)).limits.seconds,240)
 def test_all_overrides_bounded(self):
  b=OperationBudget(fixture.OP,limits=c.Limits(content=10**12,metadata=10**12,directories=10**9,namespace=10**9,records=10**9,file=10**12,depth=10**9,fds=10**9,seconds=10**9,final_pass_seconds=10**9));self.assertEqual(b.limits.fds,64);self.assertEqual(b.limits.file,32*1024*1024);self.assertEqual(b.limits.depth,32);self.assertEqual(b.limits.final_pass_seconds,40)
 def test_test_reductions_preserved(self):self.assertEqual(OperationBudget(fixture.OP,limits=replace(c.Limits(),fds=1,seconds=1)).limits.fds,1)
 def test_invalid_limits_rejected(self):
  for value in (float('nan'),float('inf'),-1,True,'240'):
   with self.assertRaises(c.Reject):OperationBudget(fixture.OP,limits=replace(c.Limits(),seconds=value))
 def test_fractional_descriptor_count_rejected(self):
  with self.assertRaises(c.Reject):OperationBudget(fixture.OP,limits=replace(c.Limits(),fds=1.5))
 def test_ordinary_limit_object_rejected(self):
  with self.assertRaises(c.Reject):OperationBudget(fixture.OP,limits={'fds':128})
 def test_nested_stage_cannot_reset(self):
  with self.f.b.root_stage('publication'):
   with self.assertRaises(c.Reject):
    with self.f.b.root_stage('capture'):pass
 def test_budget_reinit_cannot_reset(self):
  with self.assertRaises(c.Reject):self.f.b.__init__(fixture.OP)
 def test_session_cannot_refill(self):
  b=self.f.b
  with b.session('preflight'):b.charge('metadata',100)
  previous=b.used['metadata']
  with b.session('postcapture'):b.charge('metadata',100)
  self.assertEqual(b.used['metadata'],previous+100)
 def test_unauthorized_transport_transition(self):
  f=self.f;a,h=f.auth('publish-attestation-only');a['scope']='transport';raw=c.canonical(a)
  with self.assertRaises(c.Reject):i.authorization(raw,c.sha(raw),fixture.OP,'transport',f.clock)
if __name__=='__main__':unittest.main(verbosity=2)
