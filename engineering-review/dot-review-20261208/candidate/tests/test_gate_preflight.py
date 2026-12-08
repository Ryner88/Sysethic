import sys,pathlib,unittest,datetime,copy
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import gate_preflight as p
import attestation_core as c
class Preflight(unittest.TestCase):
 def setUp(self):
  self.now=datetime.datetime.now(datetime.timezone.utc);t=self.now.isoformat();db={'path':'/opt/saaoe/data/saaoe.db','device':64770,'inode':572213,'uid':996,'gid':987,'mode':'0600'};self.auth={'operation_id':'a'*32,'service_invocation_id':'b'*32,'authorized_at_utc':t,'source_binding_verified_at_utc':t};self.doc={'deployment':{'source_database':db},'reference':{'commit':p.COMMIT,'record_count':8191},'release_reference':{'members':[{}]*36},'policy':{'untracked_namespace_policy_sha256':'f'*64}};self.record={'format':'sysethic-gate1-preflight-acceptance-v1','operation_id':'a'*32,'observed_at_utc':t,'attestation_sha256':'c'*64,'source_service_invocation_id':'b'*32,'source_service_pid':12345,'database':db,'deployment_commit':p.COMMIT,'tracked_entries':8191,'release_files':36,'application_packages_sha256':'888b612ec8dc6f13a59609b6533c580f71814c2ad3f12a1f7229ced247ec61f3','namespace_policy_sha256':'f'*64,'capacity':{'available_bytes':5*1024**3,'reserve_bytes':2*1024**3,'maximum_working_allocation_bytes':1024**3,'storage_pass':True,'content_budget_pass':True},'service':{'ActiveState':'active','NRestarts':0},'timer':{'ActiveState':'inactive','UnitFileState':'disabled'},'locks_and_operations_clear':True,'reviewer_id':'SYNTHETIC_OPERATOR','kernel_source_binding':{'evidence_sha256':'d'*64,'event_pid':12345,'device':64770,'inode':572213,'uid':996,'gid':987,'mode':'0o600','event_descriptor_held_during_fstat':True,'event_type':'FAN_OPEN','observed_at_utc':t,'contents_read':False}}
 def check(self):return p.validate(self.record,self.auth,self.doc,12345,'c'*64,lambda:self.now)
 def test_exact_fresh_acceptance(self):self.assertTrue(self.check())
 def test_old_evidence(self):
  self.record['observed_at_utc']=(self.now-datetime.timedelta(seconds=61)).isoformat()
  with self.assertRaises(c.Reject):self.check()
 def test_missing_field(self):
  del self.record['kernel_source_binding']
  with self.assertRaises(c.Reject):self.check()
 def test_wrong_operation(self):
  self.record['operation_id']='e'*32
  with self.assertRaises(c.Reject):self.check()
 def test_wrong_source_invocation(self):
  self.record['source_service_invocation_id']='e'*32
  with self.assertRaises(c.Reject):self.check()
 def test_wrong_attestation(self):
  self.record['attestation_sha256']='e'*64
  with self.assertRaises(c.Reject):self.check()
 def test_namespace_policy_mismatch(self):
  self.record['namespace_policy_sha256']='e'*64
  with self.assertRaises(c.Reject):self.check()
 def test_storage_deficit(self):
  self.record['capacity']['available_bytes']=0
  with self.assertRaises(c.Reject):self.check()
 def test_no_held_kernel_event(self):
  self.record['kernel_source_binding']['event_descriptor_held_during_fstat']=False
  with self.assertRaises(c.Reject):self.check()
 def test_source_descriptor_pid_mismatch(self):
  self.record['kernel_source_binding']['event_pid']=99999
  with self.assertRaises(c.Reject):self.check()
 def test_prior_source_witness_time(self):
  self.record['kernel_source_binding']['observed_at_utc']=(self.now-datetime.timedelta(seconds=61)).isoformat()
  with self.assertRaises(c.Reject):self.check()
 def test_pending_operation(self):
  self.record['locks_and_operations_clear']=False
  with self.assertRaises(c.Reject):self.check()
 def test_verification_can_follow_held_event_without_retimestamping(self):
  self.record['kernel_source_binding']['observed_at_utc']=(self.now-datetime.timedelta(milliseconds=1)).isoformat();self.assertTrue(self.check())
if __name__=='__main__':unittest.main(verbosity=2)
