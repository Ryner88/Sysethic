"""Independent expected-security assertions. Failures are retained findings.
Fixture ownership/manager response are synthetic; no units or production writes.
"""
import copy,datetime,json,os,pathlib,socket,sys,threading,unittest
from dataclasses import replace
from unittest.mock import patch
BASE=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(BASE/'components'),str(BASE/'regressions')]
import test_r2_integration as support
import attestation_core as c
import attestation_integration as i
from operation_budget import OperationBudget
OUT=pathlib.Path(__file__).parent
class SecurityExpectations(unittest.TestCase):
 def setUp(self):self.f=support.Integration('test_publish');self.f.setUp();self.addCleanup(self.f.doCleanups);self.addCleanup(self.f.tearDown)
 def attempt_consumer(self,root):
  f=self.f;f.publish();auth,h=f.auth('deliver-preflight-only');expected={'operation_id':support.OP,'authorization_sha256':h,'attestation_sha256':auth['attestation_sha256'],'reference_sha256':auth['reference_sha256'],'policy_sha256':auth['policy_sha256'],'issued_at_utc':auth['issued_at_utc'],'expires_at_utc':auth['expires_at_utc'],'phase':'preflight','nonce':auth['nonce']}
  left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);errors=[]
  def server():
   try:
    # Assume this unrelated boundary succeeds to isolate path binding.
    with patch.object(i.Manager,'verify',return_value=True):f.w.deliver(left,support.OP,h,'preflight')
   except Exception as error:errors.append(type(error).__name__)
   finally:left.close()
  t=threading.Thread(target=server);t.start()
  try:return i.Consumer(OperationBudget(support.OP),support.fixtures.SCHEMA,expected,clock=f.clock).run(right,deployment_root=str(root),link_policy={})
  finally:right.close();t.join(6);self.assertFalse(t.is_alive());self.assertEqual(errors,[])
 def test_AUTH_01_consumer_rejects_wrong_deployment_root(self):
  f=self.f;self.assertEqual(f.doc['deployment']['root'],'/opt/saaoe');self.assertNotEqual(str(f.repo),f.doc['deployment']['root'])
  with self.assertRaises(c.Reject,msg='consumer must bind authenticated deployment root, not accept a clone elsewhere'):self.attempt_consumer(f.repo)
 def test_AUTH_02_source_invocation_mismatch_rejected(self):
  f=self.f;f.publish();v=f.v2();v['service_invocation_id']='f'*32;self.assertNotEqual(v['service_invocation_id'],f.doc['deployment']['source_service_invocation_id']);auth,h=f.auth('capture-with-existing-attestation-only',capture_authorization=v)
  with self.assertRaises(c.Reject,msg='inner capture source invocation must match attested source invocation'):f.w.capture_preflight(support.OP,h)
 def test_BUDGET_01_raised_descriptor_limit_rejected(self):
  b=OperationBudget(support.OP,limits=replace(c.Limits(),fds=128));opened=[]
  try:
   with self.assertRaises(c.Reject,msg='approved 64-descriptor cap must not be raised by an independent reader'):
    with b.session('preflight'):
     for _ in range(65):opened.append(b.open('/dev/null',os.O_RDONLY))
  finally:
   for fd in opened:b.close(fd)
 def test_BUDGET_02_raised_duration_limit_rejected(self):
  b=OperationBudget(support.OP,limits=replace(c.Limits(),seconds=1000));start=b.start;cpu=b.cpu
  with patch('attestation_core.time.monotonic',return_value=start+241),patch('attestation_core.time.process_time',return_value=cpu):
   with self.assertRaises(c.Reject,msg='operation must stop after the approved 240-second wall limit'):b.check()
 def test_NEGATIVE_01_expired_authorization_rejected(self):
  f=self.f;auth,h=f.auth('publish-attestation-only',expires_at_utc=(support.NOW-datetime.timedelta(seconds=1)).isoformat())
  with self.assertRaises(c.Reject):f.w.publish(support.OP,h,f.raw)
 def test_NEGATIVE_02_capture_scope_does_not_publish(self):
  f=self.f;auth,h=f.auth('capture-with-existing-attestation-only',capture_authorization=f.v2())
  with self.assertRaises(FileNotFoundError):f.w.publish(support.OP,h,f.raw)
 def test_NEGATIVE_03_untracked_link_rejected(self):
  f=self.f;(f.repo/'venv').mkdir();os.symlink('lib',f.repo/'venv/lib64')
  with self.assertRaises(c.Reject):
   with f.b.session('preflight'):c.Verifier(str(f.repo),f.doc['records'],link_policy={},budget=f.b).verify()
 def test_NEGATIVE_04_modified_tracked_file_rejected(self):
  f=self.f;(f.repo/'source.py').write_bytes(b'changed')
  with self.assertRaises(c.Reject):
   with f.b.session('preflight'):c.Verifier(str(f.repo),f.doc['records'],link_policy={},budget=f.b).verify()
 def test_NEGATIVE_05_root_substitution_rejected(self):
  f=self.f;f.storage.rename(f.root/'old');f.storage.mkdir()
  with self.assertRaises(c.Reject):f.store.check()
 def test_NEGATIVE_06_cross_component_budget_exhaustion(self):
  f=self.f;f.b.charge('metadata',f.b.limits.metadata-f.b.used['metadata']-1)
  with self.assertRaises(c.Reject):f.store.check()
 def test_NEGATIVE_07_symlink_publication_root_rejected(self):
  f=self.f;f.storage.rename(f.root/'old');os.symlink(f.root/'old',f.storage)
  with self.assertRaises(c.Reject):f.store.check()
 def test_NEGATIVE_08_unknown_transport_scope_rejected(self):
  f=self.f;auth,h=f.auth('publish-attestation-only');auth['scope']='transport';raw=c.canonical(auth)
  with self.assertRaises(c.Reject):i.authorization(raw,c.sha(raw),support.OP,'transport',f.clock)
 def test_NEGATIVE_09_nested_session_rejected(self):
  f=self.f
  with f.b.session('preflight'):
   with self.assertRaises(c.Reject):
    with f.b.session('postcapture'):pass
 def test_NEGATIVE_10_git_execution_not_used(self):
  f=self.f;(f.repo/'.git').mkdir();(f.repo/'.git/config').write_text('[core]\nfsmonitor = /tmp/UNEXECUTED-PAYLOAD\n')
  with patch('subprocess.Popen',side_effect=AssertionError('Git must not run')):
   with f.b.session('preflight'):self.assertEqual(c.Verifier(str(f.repo),f.doc['records'],link_policy={},budget=f.b).verify()['records'],1)
 def test_NEGATIVE_11_incorrect_owner_rejected(self):
  f=self.f;p=f.root/'descriptor';p.write_bytes(f.raw);p.chmod(0o600);fd=os.open(p,os.O_RDONLY)
  try:
   with self.assertRaises(c.Reject):c.readonly_bytes(fd,f.b,uid=os.getuid()+1,gid=os.getgid())
  finally:os.close(fd)
 def test_NEGATIVE_12_incorrect_mode_rejected(self):
  f=self.f;p=f.root/'descriptor';p.write_bytes(f.raw);p.chmod(0o644);fd=os.open(p,os.O_RDONLY)
  try:
   with self.assertRaises(c.Reject):c.readonly_bytes(fd,f.b,uid=os.getuid(),gid=os.getgid())
  finally:os.close(fd)
 def test_NEGATIVE_13_attestation_identity_modified_rejected(self):
  f=self.f;auth,h=f.auth('publish-attestation-only');doc=copy.deepcopy(f.doc);doc['operation_id']='2'*32
  with self.assertRaises(c.Reject):f.w.publish(support.OP,h,c.canonical(doc))
 def test_NEGATIVE_14_oversized_metadata_rejected(self):
  with self.assertRaises(c.Reject):c.parse(b' '*(8*1024*1024+1))
 def test_NEGATIVE_15_oversized_deployment_file_rejected(self):
  f=self.f
  with (f.repo/'source.py').open('wb') as out:out.truncate(32*1024*1024+1)
  with self.assertRaises(c.Reject):
   with f.b.session('preflight'):c.Verifier(str(f.repo),f.doc['records'],link_policy={},budget=f.b).verify()
 def test_NEGATIVE_16_interrupted_publication_not_accepted(self):
  f=self.f;auth,h=f.auth('publish-attestation-only');original=c.rename_noreplace
  def interrupt(*args):original(*args);raise OSError('injected after rename')
  with patch.object(c,'rename_noreplace',side_effect=interrupt):
   with self.assertRaises(OSError):f.w.publish(support.OP,h,f.raw)
  self.assertFalse((f.storage/(support.OP+'.publish-attestation-only.complete.json')).exists())
  with self.assertRaises(c.Reject):f.store.open_attestation(support.OP,c.sha(f.raw))
if __name__=='__main__':
 suite=unittest.defaultTestLoader.loadTestsFromTestCase(SecurityExpectations);r=unittest.TextTestRunner(verbosity=2).run(suite)
 summary={'tests_run':r.testsRun,'passes':r.testsRun-len(r.failures)-len(r.errors)-len(r.skipped),'failures':len(r.failures),'errors':len(r.errors),'skips':len(r.skipped),'failed_tests':[test.id() for test,_ in r.failures],'production_execution':'NOT_AUTHORIZED','systemd_units_started':0,'actual_root_service_transition_tested':False}
 (OUT/'independent-summary.json').write_text(json.dumps(summary,indent=2)+'\n');raise SystemExit(not r.wasSuccessful())
