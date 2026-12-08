"""Actor-side receipt checks. Root authority remains enforced independently."""
import os,pathlib,sys,unittest,copy
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_workflow as f
import workflow_common as w
class Generation(unittest.TestCase):
 def setUp(self):
  self.f=f.WorkflowTests('test_complete_synthetic_state_machine_and_unchanged_v3_compatibility');self.f.setUp();self.addCleanup(self.f.doCleanups);self.pub=self.f.produce();self.root=w.ATTEMPTS;self.root.chmod(0);self.addCleanup(self.root.chmod,0o700);self.calls=[];self.binding={'authorization_sha256':'1'*64,'capture_evidence_sha256':'2'*64};self.change=None
 def observe(self,phase):
  self.calls.append(phase);receipt={'format':'sysethic-root-attempt-observation-v1','operation_id':self.f.op,'attempt_directory':str(self.root/('fresh-transport-'+self.f.op)),'phase':phase,**self.binding,'transport_authorized':False}
  return self.change(receipt) if self.change else receipt
 def generate(self,**kw):return self.f.generate(self.pub,attempt_observer=self.observe,attempt_binding=self.binding,**kw)
 def test_generation_does_not_traverse_private_attempt_root(self):
  self.assertNotEqual(os.geteuid(),0);result=self.generate();self.assertFalse(result['transport_execution_authorized']);self.assertEqual(self.calls,['before-draft','before-publication']);self.root.chmod(0o700);self.assertEqual(list(self.root.iterdir()),[])
 def test_legacy_without_root_observer_still_rejects_private_root(self):
  with self.assertRaises(PermissionError):self.f.generate(self.pub)
 def test_boolean_is_not_authority(self):
  self.change=lambda r:True
  with self.assertRaisesRegex(w.Stop,'attempt_observation_binding'):self.generate()
 def test_wrong_operation_rejected(self):
  self.change=lambda r:dict(r,operation_id='b'*32)
  with self.assertRaisesRegex(w.Stop,'attempt_observation_binding'):self.generate()
 def test_wrong_path_rejected(self):
  self.change=lambda r:dict(r,attempt_directory='/tmp/other')
  with self.assertRaisesRegex(w.Stop,'attempt_observation_binding'):self.generate()
 def test_wrong_authorization_hash_rejected(self):
  self.change=lambda r:dict(r,authorization_sha256='f'*64)
  with self.assertRaisesRegex(w.Stop,'attempt_observation_binding'):self.generate()
 def test_wrong_capture_hash_rejected(self):
  self.change=lambda r:dict(r,capture_evidence_sha256='f'*64)
  with self.assertRaisesRegex(w.Stop,'attempt_observation_binding'):self.generate()
 def test_replayed_phase_rejected(self):
  self.change=lambda r:dict(r,phase='before-draft')
  with self.assertRaisesRegex(w.Stop,'attempt_observation_binding'):self.generate()
  self.assertEqual(list(w.DRAFT_ROOT.iterdir()),[])
 def test_transport_authority_rejected(self):
  self.change=lambda r:dict(r,transport_authorized=True)
  with self.assertRaisesRegex(w.Stop,'attempt_observation_binding'):self.generate()
 def test_late_occupied_attempt_prevents_draft(self):
  def occupied(receipt):
   if receipt['phase']=='before-publication':raise w.Stop('attempt_path_occupied')
   return receipt
  self.change=occupied
  with self.assertRaisesRegex(w.Stop,'attempt_path_occupied'):self.generate()
  self.assertEqual(list(w.DRAFT_ROOT.iterdir()),[])
if __name__=='__main__':unittest.main(verbosity=2)
