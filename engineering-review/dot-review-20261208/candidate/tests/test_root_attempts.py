"""Descriptor and protocol tests; root ownership explicitly modeled to current UID."""
import pathlib,os,sys,tempfile,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import root_attempts as r
import workflow_common as w
import privileged_dispatcher as d
import capture_session as cs
class Attempts(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-root-attempt-model-');self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name)/'attempts';self.root.mkdir(mode=0o700);self.enterContext(patch.object(w,'ATTEMPTS',self.root));self.enterContext(patch.object(r,'ROOT_UID',os.geteuid()));self.enterContext(patch.object(r,'ROOT_GID',os.getegid()));self.b=cs.root_budget('a'*32);self.ok=True;self.g=r.Guard('a'*32,self.b,'1'*64,'2'*64,lambda:self.ok);self.path=self.root/('fresh-transport-'+'a'*32)
 def start(self):return self.g.check('controller-start')
 def test_exact_operation_receipt_no_allocation(self):
  self.start();receipt=self.g.check('before-draft',actor=True);self.assertEqual(receipt['operation_id'],'a'*32);self.assertEqual(receipt['authorization_sha256'],'1'*64);self.assertEqual(receipt['capture_evidence_sha256'],'2'*64);self.assertEqual(receipt['attempt_directory'],str(self.path));self.assertFalse(receipt['transport_authorized']);self.assertEqual(list(self.root.iterdir()),[]);self.assertEqual(self.b.used['fds'],0)
 def test_all_phases_and_adoption_rechecks(self):
  self.start();self.g.check('before-draft',actor=True);self.g.check('before-publication',actor=True);self.g.actor_observed()
  for phase in ('before-seal','after-adoption','completion'):self.g.check(phase)
  self.assertEqual(list(self.root.iterdir()),[])
 def test_existing_directory_rejected(self):
  self.path.mkdir()
  with self.assertRaisesRegex(w.Stop,'attempt_path_occupied'):self.start()
 def test_existing_regular_file_rejected(self):
  self.path.write_bytes(b'synthetic')
  with self.assertRaisesRegex(w.Stop,'attempt_path_occupied'):self.start()
 def test_symlink_not_followed(self):
  target=self.root.parent/'victim';target.write_bytes(b'unchanged');self.path.symlink_to(target)
  with self.assertRaisesRegex(w.Stop,'attempt_path_occupied'):self.start()
  self.assertEqual(target.read_bytes(),b'unchanged')
 def test_late_addition_rejected(self):
  self.start();self.g.check('before-draft',actor=True);self.path.mkdir()
  with self.assertRaisesRegex(w.Stop,'attempt_path_occupied'):self.g.check('before-publication',actor=True)
 def test_missing_actor_observations_rejected(self):
  self.start()
  with self.assertRaisesRegex(w.Stop,'attempt_actor_observations_missing'):self.g.actor_observed()
 def test_replayed_actor_phase_rejected(self):
  self.start();self.g.check('before-draft',actor=True)
  with self.assertRaisesRegex(w.Stop,'attempt_observation_order'):self.g.check('before-draft',actor=True)
 def test_out_of_order_phase_rejected(self):
  self.start()
  with self.assertRaisesRegex(w.Stop,'attempt_observation_order'):self.g.check('before-publication',actor=True)
 def test_changed_root_identity_rejected(self):
  self.start();self.root.rename(self.root.with_name('retained'));self.root.mkdir(mode=0o700)
  with self.assertRaisesRegex(w.Stop,'attempt_root_identity_changed'):self.g.check('before-draft',actor=True)
 def test_replaced_root_symlink_rejected(self):
  self.start();saved=self.root.with_name('saved');self.root.rename(saved);self.root.symlink_to(saved)
  with self.assertRaises(OSError):self.g.check('before-draft',actor=True)
 def test_wrong_mode_rejected(self):
  self.root.chmod(0o750)
  with self.assertRaisesRegex(w.Stop,'attempt_root_owner_mode'):self.start()
 def test_context_revocation_rejected(self):
  self.ok=False
  with self.assertRaisesRegex(w.Stop,'attempt_current_context'):self.start()
 def test_budget_exhaustion_fails_closed(self):
  self.b.charge('metadata',self.b.limits.metadata)
  with self.assertRaises(Exception):self.start()
  self.assertEqual(self.b.used['fds'],0)
 def test_failure_immediately_after_open_does_not_leak(self):
  with patch.object(self.b,'sig',side_effect=RuntimeError('injected')):
   with self.assertRaises(RuntimeError):self.start()
  self.assertEqual(self.b.used['fds'],0)
 def test_operation_mismatch_rejected(self):
  with self.assertRaisesRegex(w.Stop,'attempt_root_context'):r.Guard('b'*32,self.b,'1'*64,'2'*64,lambda:True)
 def test_mount_change_rejected(self):
  mount=self.b.mount;count=[0]
  def different(fd):count[0]+=1;return mount(fd)+(1 if count[0]>1 else 0)
  with patch.object(self.b,'mount',side_effect=different):
   with self.assertRaisesRegex(w.Stop,'attempt_root_mount_boundary'):self.start()
 def test_legacy_rpc_cannot_observe_attempt(self):
  with self.assertRaisesRegex(w.Stop,'attempt_rpc_not_authorized'):d.Protocol(object()).handle({'method':'ATTEMPT','args':['before-draft']})
 def test_rpc_cannot_check_before_preflight(self):
  with self.assertRaisesRegex(w.Stop,'attempt_rpc_not_authorized'):d.Protocol(object(),captured=True).handle({'method':'ATTEMPT','args':['before-draft']})
 def test_rpc_cannot_supply_path(self):
  protocol=d.Protocol(object(),captured=True);protocol.handle({'method':'PREFLIGHT','args':[]})
  with self.assertRaisesRegex(w.Stop,'rpc_method_or_arity'):protocol.handle({'method':'ATTEMPT','args':['before-draft','/tmp/other']})
 def test_rpc_returns_only_root_backend_observation(self):
  self.start();guard=self.g
  class Backend:
   def attempt(self,phase):return guard.check(phase,actor=True)
  protocol=d.Protocol(Backend(),captured=True);protocol.handle({'method':'PREFLIGHT','args':[]});receipt=protocol.handle({'method':'ATTEMPT','args':['before-draft']});self.assertEqual(receipt['operation_id'],'a'*32);self.assertEqual(guard.actor_phases,['before-draft'])
if __name__=='__main__':unittest.main(verbosity=2)
