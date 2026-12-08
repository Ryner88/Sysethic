"""Full captured completion through modeled root adoption; no systemd or transport.
Qualification/specification use real disposable bundles; UID0 metadata and the
privileged adoption calls are modeled, not reported as actual privileged tests.
"""
import sys,pathlib,os,json,datetime,unittest,functools,copy
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_captured_qualification as fixtures
import gate1_completion as g
import captured_qualification as q
import completion_journal as j
import workflow_common as w
import capture_session
class Completion(unittest.TestCase):
 def setUp(self):
  self.fixture=fixtures.Captured('test_exact_captured_qualification_and_v3_specification');self.fixture.setUp();self.addCleanup(self.fixture.doCleanups);self.f=self.fixture.f;self.b=capture_session.root_budget(self.f.op);self.b.start=self.fixture.budget.start;self.b.restrict_deadline_ns(min(self.b.deadline_ns,self.fixture.budget.deadline_ns));self.fd=None;self.authfd=None;self.addCleanup(self.close)
  self.enterContext(patch.object(g,'require_root',return_value=None));self.enterContext(patch.object(j,'ROOT_UID',os.geteuid()));self.enterContext(patch.object(j,'ROOT_GID',os.getegid()));self.enterContext(patch.object(j.d,'AUTH_UID',os.geteuid()));self.enterContext(patch.object(j.d,'AUTH_GID',os.getegid()))
  self.enterContext(patch.object(g.dispatcher,'OFFHOST_ROOT',self.f.sealed))
  original=j.d.validate;self.enterContext(patch.object(j.d,'validate',side_effect=lambda fd,uid,gid,mode:original(fd,os.geteuid(),os.getegid(),mode)))
  import attestation_core as c
  reader=c.readonly_bytes;self.enterContext(patch.object(c,'readonly_bytes',side_effect=lambda fd,b,**kw:reader(fd,b,uid=os.getuid(),gid=os.getgid())))
  current=w.timestamp(self.fixture.start);self.auth={'format':'sysethic-coordinated-authorization-v2','operation_id':self.f.op,'scope':'one-capture-local-qualification-and-specification-only','authorized_at_utc':(current-datetime.timedelta(seconds=1)).isoformat(),'expires_at_utc':(current+datetime.timedelta(seconds=240)).isoformat(),'uploader_key_name':'sysethic-production-uploader-SYNTHETIC','uploader_key_id_sha256':w.digest(b'SYNTHETIC_ID'),'uploader_expiration_utc':(current+datetime.timedelta(hours=24)).isoformat(),'service_invocation_id':'b'*32,'source_binding_verified_at_utc':(current-datetime.timedelta(seconds=1)).isoformat()}
  self.enterContext(patch.object(g.root_attempts,'ROOT_UID',os.geteuid()));self.enterContext(patch.object(g.root_attempts,'ROOT_GID',os.getegid()))
  self.context=lambda *args:True
  def actor_session(auth,start,backend,offhost,**kwargs):
   self.assertTrue(kwargs['captured']);self.assertIs(kwargs['budget'],self.b);protocol=g.dispatcher.Protocol(backend,captured=True);result=kwargs['actor_function'](auth,start,lambda method,args:protocol.handle({'method':method,'args':args}),backend.boot_id,offhost);self.assertEqual(protocol.phase,'VERIFIED');return result
  self.enterContext(patch.object(g.dispatcher,'_root_actor_session',side_effect=actor_session))
  self.seal=self.enterContext(patch.object(g.adoption,'seal_actor_specification',return_value={'specification_path':str(w.SPEC_ROOT/self.f.op/'operation.json'),'specification_sha256':'a'*64,'operation_id':self.f.op,'authoritative_owner':'root:root','transport_execution_authorized':False}));self.handoff=self.enterContext(patch.object(g.adoption,'handoff_to_actor',return_value={'actor_copy_authoritative':False,'transport_execution_authorized':False}))
 def close(self):
  for fd in (self.fd,self.authfd):
   if fd is not None:os.close(fd)
 def call(self):
  self.close();self.fd=None;self.authfd=None;self.fixture.write();self.fd=os.dup(self.fixture.fd);proof_hash=w.sha(self.fixture.path);path=self.f.root/'capture-auth.json';path.write_text(json.dumps(self.auth));path.chmod(0o600);self.authfd=os.open(path,os.O_RDONLY)
  return g.complete(self.authfd,w.sha(path),self.fd,proof_hash,budget=self.b,offhost=__import__('test_workflow').o,context_check=self.context)
 def test_end_to_end_qualification_specification_and_completion(self):
  result=self.call();self.assertEqual(result['status'],'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED');self.assertFalse(result['transport_execution_authorized']);self.assertEqual(self.f.adapter.calls,1);self.seal.assert_called_once();self.handoff.assert_called_once();self.assertTrue((w.DISPATCH_ROOT/self.f.op/'complete.json').exists())
 def test_forged_actor_observation_cannot_replace_root_rpc(self):
  original=g.generator.generate
  def forged(request,**kwargs):
   binding=kwargs['attempt_binding'];op=request['operation_id']
   kwargs['attempt_observer']=lambda phase:{'format':'sysethic-root-attempt-observation-v1','operation_id':op,'attempt_directory':str(w.ATTEMPTS/('fresh-transport-'+op)),'phase':phase,**binding,'transport_authorized':False}
   return original(request,**kwargs)
  with patch.object(g.generator,'generate',side_effect=forged):
   with self.assertRaisesRegex(w.Stop,'attempt_actor_observations_missing'):self.call()
  self.seal.assert_not_called();self.assertFalse((w.DISPATCH_ROOT/self.f.op/'complete.json').exists())
 def test_attempt_created_during_adoption_prevents_completion(self):
  def occupied(*args,**kwargs):
   (w.ATTEMPTS/('fresh-transport-'+self.f.op)).mkdir(mode=0o700)
   return {'specification_path':str(w.SPEC_ROOT/self.f.op/'operation.json'),'specification_sha256':'a'*64,'operation_id':self.f.op,'authoritative_owner':'root:root','transport_execution_authorized':False}
  self.seal.side_effect=occupied
  with self.assertRaisesRegex(w.Stop,'attempt_path_occupied'):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op/'complete.json').exists())
 def test_wrong_source_invocation_before_claim(self):
  self.auth['service_invocation_id']='f'*32
  with self.assertRaises(w.Stop):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op).exists());self.seal.assert_not_called()
 def test_wrong_scope_before_claim(self):
  self.auth['scope']='transport'
  with self.assertRaises(w.Stop):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op).exists())
 def test_expired_authorization_before_claim(self):
  self.auth['expires_at_utc']=(w.now()-datetime.timedelta(seconds=1)).isoformat()
  with self.assertRaises(w.Stop):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op).exists())
 def test_budget_reset_before_claim(self):
  self.b=capture_session.root_budget(self.f.op)
  with self.assertRaises(w.Stop):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op).exists())
 def test_failed_context_before_claim(self):
  self.context=lambda *args:False
  with self.assertRaises(w.Stop):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op).exists())
 def test_unauthorized_operation(self):
  self.auth['operation_id']='d'*32
  with self.assertRaises(w.Stop):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op).exists())
 def test_failed_adoption_never_completes_or_retries(self):
  self.seal.side_effect=OSError('fixture adoption failure')
  with self.assertRaises(OSError):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op/'complete.json').exists());self.handoff.assert_not_called()
  with self.assertRaises(Exception):self.call()
 def test_exhausted_content_budget_before_claim(self):
  self.b.charge('content',self.b.limits.content)
  with self.assertRaises(Exception):self.call()
  self.assertFalse((w.DISPATCH_ROOT/self.f.op).exists())
 def test_continuation_preserves_deadline_and_spent_counters(self):
  digest=self.fixture.write();self.fixture.proof['operation_budget']['used']['metadata']=12345;digest=self.fixture.write()
  with patch.object(g,'current_boot_id',return_value=self.fixture.proof['boot_id']):b=g.continuation_budget(self.fixture.fd,digest)
  self.assertLessEqual(b.deadline_ns,self.fixture.proof['operation_budget']['deadline_monotonic_ns']);self.assertGreaterEqual(b.used['metadata'],12345+1024*1024)
 def test_continuation_rejects_other_boot(self):
  digest=self.fixture.write()
  with patch.object(g,'current_boot_id',return_value='f'*32):
   with self.assertRaises(w.Stop):g.continuation_budget(self.fixture.fd,digest)
if __name__=='__main__':unittest.main(verbosity=2)
