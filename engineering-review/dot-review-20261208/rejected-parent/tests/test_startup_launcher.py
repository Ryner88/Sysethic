"""Unit-start commands are captured, never executed. Authority/store operations
use real durable disposable fixtures; root identity/ownership modeled explicitly.
"""
import pathlib,sys,os,json,hashlib,datetime,unittest,copy
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'regressions')]
import test_r2_integration as f
import startup_launcher as l
import capture_session as session
import unit_lifetime
import attestation_core as c
class Launcher(unittest.TestCase):
 def setUp(self):
  self.f=f.Integration('test_publish')
  with patch.object(f,'OperationBudget',side_effect=session.root_budget):self.f.setUp()
  self.addCleanup(self.f.doCleanups);self.addCleanup(self.f.tearDown);self.enterContext(self.f.fixture_location());self.f.publish();self.lease=self.enterContext(patch.object(unit_lifetime,'Lease'));self.lease.return_value.pid=4242;self.lease.return_value.invocation='a'*32;self.preflight=self.enterContext(patch.object(l.gate_preflight,'require_accepted',return_value=True));self.enterContext(patch.object(l,'STAGE',P));self.enterContext(patch.object(l.authority,'STORAGE',str(self.f.storage)));self.enterContext(patch.object(l.bridge,'_broker_pid',return_value={}));self.enterContext(patch.object(l.session,'check_source_invocation',return_value=4242))
  t=f.NOW.isoformat();self.auth={'format':'sysethic-coordinated-authorization-v2','operation_id':f.OP,'scope':'one-capture-local-qualification-and-specification-only','authorized_at_utc':t,'expires_at_utc':(f.NOW+datetime.timedelta(seconds=300)).isoformat(),'uploader_key_name':'sysethic-production-uploader-fixture','uploader_key_id_sha256':'1'*64,'uploader_expiration_utc':(f.NOW+datetime.timedelta(hours=3)).isoformat(),'service_invocation_id':'2'*32,'source_binding_verified_at_utc':t};self.authpath=self.f.root/'v2.json';self.fd=None;self.commands=[];self.states=[{'LoadState':'not-found'},{'LoadState':'loaded','ActiveState':'activating','MainPID':'4242','InvocationID':'a'*32}]
  capsule={'format':'sysethic-gate1-startup-v1','operation_id':f.OP,'schema_sha256':json.loads((P/'startup-contract.json').read_text())['code_pins']['attestation.schema.json']};(self.f.storage/(f.OP+'.launch-input.json')).write_bytes(c.canonical(capsule));(self.f.storage/(f.OP+'.launch-input.json')).chmod(0o600)
  uid,gid=os.getuid(),os.getgid();original=c.readonly_bytes
  def reader(fd,b,**kwargs):self.assertIn(kwargs,({'uid':0,'gid':0},{'uid':uid,'gid':gid}));return original(fd,b,uid=uid,gid=gid)
  self.enterContext(patch.object(c,'readonly_bytes',side_effect=reader))
  def source(path,pin,limit):
   raw=path.read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),pin);self.assertLessEqual(len(raw),limit);return os.open(path,os.O_RDONLY),raw
  self.enterContext(patch.object(l,'held',side_effect=source));self.enterContext(patch.object(l.Commands,'state',side_effect=lambda:self.states.pop(0)))
  def command(instance,tool,args,timeout):self.commands.append((tool,args));return 0,b''
  self.enterContext(patch.object(l.Commands,'run',command))
 def tearDown(self):
  if self.fd is not None:os.close(self.fd)
 def call(self):
  raw=c.canonical(self.auth);self.authpath.write_bytes(raw);self.authpath.chmod(0o600)
  if self.fd is not None:os.close(self.fd)
  self.fd=os.open(self.authpath,os.O_RDONLY)
  with patch.object(os,'geteuid',return_value=0),patch.object(os,'getegid',return_value=0):return l.launch(self.f.w,self.fd,c.sha(raw),c.sha(self.f.raw))
 def intent(self):return self.f.storage/(f.OP+'.worker-start.claim.json')
 def test_exact_pinned_unit_and_entry(self):
  result=self.call();self.assertEqual(result['pid'],4242);self.assertEqual(len(self.commands),1);tool,args=self.commands[0];self.assertEqual(tool,'/usr/bin/systemd-run');self.assertIn('--unit=saaoe-qualification-capture.service',args);self.assertEqual(args[-6:],['/usr/bin/python3.12','-I','-S','-B','/run/credentials/saaoe-qualification-capture.service/entry.py','worker']);self.assertTrue(self.intent().exists());self.assertEqual(self.f.b.used['fds'],2)
 def test_transport_scope_cannot_start(self):
  self.auth['scope']='transport'
  with self.assertRaises(Exception):self.call()
  self.assertEqual(self.commands,[]);self.assertFalse(self.intent().exists())
 def test_publication_scope_cannot_start(self):
  self.auth['scope']='publish-attestation-only'
  with self.assertRaises(Exception):self.call()
  self.assertEqual(self.commands,[])
 def test_expired_capture_cannot_start(self):
  self.auth['expires_at_utc']=(f.NOW-datetime.timedelta(seconds=1)).isoformat()
  with self.assertRaises(Exception):self.call()
  self.assertFalse(self.intent().exists())
 def test_stale_source_cannot_start(self):
  self.auth['source_binding_verified_at_utc']=(f.NOW-datetime.timedelta(seconds=61)).isoformat()
  with self.assertRaises(Exception):self.call()
  self.assertEqual(self.commands,[])
 def test_cross_operation_cannot_start(self):
  self.auth['operation_id']='2'*32
  with self.assertRaises(Exception):self.call()
  self.assertEqual(self.commands,[])
 def test_changed_source_invocation_cannot_start(self):
  self.auth['service_invocation_id']='3'*32
  with self.assertRaises(c.Reject):self.call()
  self.assertFalse(self.intent().exists())
 def test_occupied_unit_cannot_start(self):
  self.states[0]={'LoadState':'loaded'}
  with self.assertRaisesRegex(c.Reject,'unit_occupied'):self.call()
  self.assertFalse(self.intent().exists())
 def test_existing_intent_not_reused(self):
  self.intent().write_bytes(b'prior');self.intent().chmod(0o600)
  with self.assertRaises(FileExistsError):self.call()
  self.assertEqual(self.commands,[])
 def test_capsule_operation_mismatch(self):
  path=self.f.storage/(f.OP+'.launch-input.json');doc=c.parse(path.read_bytes());doc['operation_id']='2'*32;path.write_bytes(c.canonical(doc))
  with self.assertRaisesRegex(c.Reject,'capsule_binding'):self.call()
  self.assertFalse(self.intent().exists())
 def test_source_code_hash_substitution(self):
  with patch.object(l,'CONTRACT_SHA','0'*64):
   with self.assertRaises(AssertionError):self.call()
  self.assertFalse(self.intent().exists())
 def test_start_failure_preserves_intent(self):
  with patch.object(l.Commands,'run',return_value=(1,b'')):
   with self.assertRaisesRegex(c.Reject,'start_uncertain'):self.call()
  self.assertTrue(self.intent().exists());self.assertTrue(self.f.b.failed)
 def test_worker_early_exit_not_success(self):
  self.states[1]={'LoadState':'loaded','ActiveState':'failed','MainPID':'0','InvocationID':''}
  with self.assertRaisesRegex(c.Reject,'exit_before_ticket'):self.call()
  self.assertTrue(self.intent().exists())
 def test_no_capture_authority_consumed_by_startup(self):
  self.call();self.assertFalse((self.f.storage/(f.OP+'.capture-with-existing-attestation-only.consumed.json')).exists())
 def test_missing_fresh_preflight_prevents_start(self):
  self.preflight.side_effect=FileNotFoundError('synthetic missing acceptance')
  with self.assertRaises(FileNotFoundError):self.call()
  self.assertEqual(self.commands,[]);self.assertFalse(self.intent().exists())
if __name__=='__main__':unittest.main(verbosity=2)
