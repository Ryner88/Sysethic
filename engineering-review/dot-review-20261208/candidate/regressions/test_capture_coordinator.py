"""Synthetic coordinator tests using durable existing Workflow/FixedStore fixture.
PID1 provenance and root process identity are modeled, never claimed exercised.
"""
import pathlib,sys,datetime,copy,os,socket,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'regressions')]
import test_r2_integration as f
import capture_session as cs
import attestation_integration as ai
import attestation_core as c
class CoordinatorTests(unittest.TestCase):
 def setUp(self):
  self.f=f.Integration('test_publish');
  with patch.object(f,'OperationBudget',side_effect=cs.root_budget):self.f.setUp()
  self.addCleanup(self.f.doCleanups);self.addCleanup(self.f.tearDown);self.enterContext(self.f.fixture_location());self.enterContext(patch.object(cs,'DEPLOYMENT',str(self.f.repo)))
  self.f.publish();self.source=self.enterContext(patch.object(cs,'check_source_invocation',return_value=4242));self.manager=self.enterContext(patch.object(cs.Manager,'verify',return_value=True))
  t=f.NOW.isoformat();end=(f.NOW+datetime.timedelta(seconds=300)).isoformat();v2={'format':'sysethic-coordinated-authorization-v2','operation_id':f.OP,'scope':'one-capture-local-qualification-and-specification-only','authorized_at_utc':t,'expires_at_utc':end,'uploader_key_name':'sysethic-production-uploader-fixture','uploader_key_id_sha256':'1'*64,'uploader_expiration_utc':(f.NOW+datetime.timedelta(hours=3)).isoformat(),'service_invocation_id':'2'*32,'source_binding_verified_at_utc':t}
  self.cap,self.digest=self.f.auth('capture-with-existing-attestation-only',capture_authorization=v2)
  self.phases={}
  for n,phase in enumerate(('preflight','postcapture')):
   _,h=self.f.auth('deliver-'+phase+'-only',nonce=str(n+1)*64);self.phases[phase]=h
  self.left,self.right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);self.addCleanup(self.left.close);self.addCleanup(self.right.close)
  with patch.object(os,'geteuid',return_value=0),patch.object(os,'getegid',return_value=0):self.coordinator=cs.RootCoordinator(self.f.w)
 def prepare(self):return self.coordinator.prepare(self.left,self.digest,self.phases)
 def claim(self):return self.f.storage/(f.OP+'.capture-with-existing-attestation-only.consumed.json')
 def test_durable_capture_claim_and_phase_bindings(self):
  raw=self.prepare();ticket=cs.validate_ticket(raw,c.sha(raw),self.f.b,self.f.clock);self.assertTrue(self.claim().exists());self.assertEqual(ticket['capture_authorization_sha256'],self.digest);self.assertFalse(ticket['capture_preflight_receipt']['transport_authorized']);self.assertEqual(len(self.source.call_args_list),1)
 def test_manager_rejects_before_capture_claim(self):
  self.manager.side_effect=c.Reject('manager_provenance')
  with self.assertRaisesRegex(c.Reject,'manager_provenance'):self.prepare()
  self.assertFalse(self.claim().exists())
 def test_source_rejects_before_capture_claim(self):
  self.source.side_effect=c.Reject('source_invocation')
  with self.assertRaisesRegex(c.Reject,'source_invocation'):self.prepare()
  self.assertFalse(self.claim().exists())
 def test_phase_caller_mismatch_before_claim(self):
  caller=copy.deepcopy(self.cap['caller']);caller['invocation_id']='f'*32;_,h=self.f.auth('deliver-postcapture-only',caller=caller);self.phases['postcapture']=h
  with self.assertRaisesRegex(c.Reject,'authorization_binding'):self.prepare()
  self.assertFalse(self.claim().exists())
 def test_phase_digest_mismatch_before_claim(self):
  self.phases['preflight']='0'*64
  with self.assertRaises(c.Reject):self.prepare()
  self.assertFalse(self.claim().exists())
 def test_phase_scope_cannot_be_capture(self):
  self.phases['preflight']=self.digest
  with self.assertRaises(c.Reject):self.prepare()
  self.assertFalse(self.claim().exists())
 def test_cross_attestation_before_claim(self):
  _,h=self.f.auth('deliver-postcapture-only',attestation_sha256='0'*64);self.phases['postcapture']=h
  with self.assertRaisesRegex(c.Reject,'authorization_binding'):self.prepare()
  self.assertFalse(self.claim().exists())
 def test_duplicate_prepare_not_retried(self):
  self.prepare()
  with self.assertRaisesRegex(c.Reject,'single_use'):self.prepare()
 def test_postcapture_cannot_precede_preflight(self):
  self.prepare()
  with self.assertRaisesRegex(c.Reject,'phase_order'):self.coordinator.deliver(self.left,'postcapture')
 def test_unprepared_cannot_deliver(self):
  with self.assertRaisesRegex(c.Reject,'phase_order'):self.coordinator.deliver(self.left,'preflight')
 def test_existing_consumed_capture_cannot_be_reused(self):
  self.f.w.store.claim(f.OP,'capture-with-existing-attestation-only',{'status':'prior-claim'})
  with self.assertRaises(FileExistsError):self.prepare()
 def test_existing_budget_reservation_cannot_reset(self):
  self.f.w.store.reserve_stage('capture')
  with self.assertRaisesRegex(c.Reject,'already_reserved'):self.prepare()
if __name__=='__main__':unittest.main(verbosity=2)
