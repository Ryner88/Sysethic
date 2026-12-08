"""Root publisher contract with modeled ownership/PID1 state and real /tmp writes."""
import sys,pathlib,os,json,copy,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests'),str(P/'regressions')]
import test_r2_integration as rootfixtures
import test_captured_qualification as fixtures
import capture_evidence as e
import capture_session as cs
import attestation_core as c
import workflow_common as w
class Evidence(unittest.TestCase):
 def setUp(self):
  self.case=fixtures.Captured('test_exact_captured_qualification_and_v3_specification');self.case.setUp();self.addCleanup(self.case.doCleanups);self.proof=self.case.proof
  self.root=rootfixtures.Integration('test_publish')
  with patch.object(rootfixtures,'OP',self.case.f.op),patch.object(rootfixtures,'OperationBudget',side_effect=cs.root_budget):self.root.setUp()
  self.addCleanup(self.root.doCleanups);self.addCleanup(self.root.tearDown);self.root.w.clock=w.now;self.b=self.root.b;self.proof['operation_budget']={'started_monotonic_ns':int(self.b.start*1000000000),'deadline_monotonic_ns':self.b.deadline_ns,'used':{k:self.b.used[k] for k in ('metadata','content','directories','namespace','tracked','symlinks')}};op=self.b.operation_id
  self.records={op+'.capture-ticket.json':{'operation_id':op,'caller':{'pid':self.proof['pid'],'invocation_id':self.proof['invocation_id']},'attestation_sha256':self.proof['attestation_sha256'],'reference_sha256':self.proof['reference_sha256'],'capture_authorization_sha256':'a'*64,'capture_preflight_receipt':{'authorization_v2':{'service_invocation_id':self.proof['source_service_invocation_id']}},'phase_grants':{phase:{'authorization_sha256':('b' if phase=='preflight' else 'c')*64} for phase in ('preflight','postcapture')}},op+'.capture-with-existing-attestation-only.consumed.json':{'state':'CAPTURE_PREFLIGHT_CONSUMED_NOT_TRANSPORT_AUTHORIZED','operation_id':op,'attestation_sha256':self.proof['attestation_sha256'],'authorization_sha256':'a'*64},op+'.capture-runtime.json':{'operation_id':op,'state':'WORKER_EXIT_VERIFIED_JOURNAL_AND_BUNDLE_QUALIFICATION_REQUIRED','pid':self.proof['pid'],'invocation_id':self.proof['invocation_id'],'transport_authorized':False,'unit_result':{'ActiveState':'inactive','MainPID':'0','Result':'success','ExecMainStatus':'0','InvocationID':self.proof['invocation_id']}},op+'.capture-start.json':{'format':'sysethic-capture-start-v1','operation_id':op,'backup_started_at_utc':self.proof['backup_started_at_utc'],'source_service_invocation_id':self.proof['source_service_invocation_id']}}
  for phase in ('preflight','postcapture'):self.records[op+'.deliver-'+phase+'-only.consumed.json']={'operation_id':op,'state':'DELIVERY_RESERVED_NO_RETRY','phase':phase,'invocation_id':self.proof['invocation_id'],'unit':self.proof['unit'],'authorization_sha256':('b' if phase=='preflight' else 'c')*64,'attestation_sha256':self.proof['attestation_sha256']}
  doc={'reference':{'commit':self.proof['source']['commit']},'records':[{}]*8191,'release_reference':{'members':[{'path':path,'sha256':sha} for path,sha in self.proof['release_files'].items()]}}
  def opened(*args):
   self.b.charge('fds',1);return os.open('/dev/null',os.O_RDONLY),c.canonical(doc)
  self.enterContext(patch.object(self.root.store,'open_attestation',side_effect=opened));self.enterContext(patch.object(self.root.store,'_read',side_effect=lambda name,limit=65536:c.canonical(self.records[name])))
 def call(self):
  with patch.object(e.os,'geteuid',return_value=0),patch.object(e.os,'getegid',return_value=0):return e.publish(self.root.w,self.proof)
 def test_publishes_exact_root_handoff(self):
  result=self.call();path=self.root.storage/result['name'];self.assertEqual(c.sha(path.read_bytes()),result['sha256']);self.assertEqual(json.loads(path.read_bytes())['operation_budget']['started_monotonic_ns'],int(self.b.start*1000000000));self.assertEqual(path.stat().st_mode&0o777,0o600)
 def test_duplicate_publication_no_replace(self):
  self.call()
  with self.assertRaises(Exception):self.call()
 def test_unconsumed_capture_denied(self):
  self.records[self.b.operation_id+'.capture-with-existing-attestation-only.consumed.json']['state']='NOT_CONSUMED'
  with self.assertRaises(c.Reject):self.call()
 def test_wrong_postcapture_grant(self):
  self.records[self.b.operation_id+'.deliver-postcapture-only.consumed.json']['authorization_sha256']='f'*64
  with self.assertRaises(c.Reject):self.call()
 def test_wrong_runtime_invocation(self):
  self.records[self.b.operation_id+'.capture-runtime.json']['invocation_id']='f'*32
  with self.assertRaises(c.Reject):self.call()
 def test_failed_unit_not_publishable(self):
  self.records[self.b.operation_id+'.capture-runtime.json']['unit_result']['ExecMainStatus']='1'
  with self.assertRaises(c.Reject):self.call()
 def test_original_start_not_reset(self):
  self.records[self.b.operation_id+'.capture-start.json']['backup_started_at_utc']=w.now().isoformat()
  with self.assertRaises(c.Reject):self.call()
 def test_missing_consumption_evidence(self):
  del self.records[self.b.operation_id+'.deliver-preflight-only.consumed.json']
  with self.assertRaises(KeyError):self.call()
 def test_wrong_operation_before_publication(self):
  self.proof['operation_id']='f'*32
  with self.assertRaises(c.Reject):self.call()
 def test_budget_origin_mismatch(self):
  self.proof['operation_budget']['started_monotonic_ns']+=1
  with self.assertRaises(c.Reject):self.call()
if __name__=='__main__':unittest.main(verbosity=2)
