import contextlib,functools,stat,copy,datetime,hashlib,importlib.util,json,os,pathlib,socket,sys,tempfile,threading,unittest
from dataclasses import replace
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
# Fixture data helpers are unchanged; do not run the r1 suite as r2 evidence.
import test_attestation as fixtures
import attestation_core as c
from operation_budget import OperationBudget
import attestation_integration as i
from manager_identity import Manager
OP=fixtures.OP;NOW=datetime.datetime(2026,11,21,12,tzinfo=datetime.timezone.utc)
def synthetic_location(test):
 @functools.wraps(test)
 def run(self,*args,**kwargs):
  with self.fixture_location():return test(self,*args,**kwargs)
 return run
class Integration(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-r2-fixture-');self.root=pathlib.Path(self.tmp.name);self.storage=self.root/'authority';self.storage.mkdir(mode=0o700);self.repo=self.root/'repo';self.repo.mkdir();(self.repo/'source.py').write_bytes(b'ok');self.doc=fixtures.payload();self.raw=c.canonical(self.doc);self.clock=lambda:NOW
  self.patches=[patch.object(i,'ROOT_UID',os.getuid()),patch.object(i,'ROOT_GID',os.getgid()),patch.object(i.FixedStore,'_open_installation_root',self.open_fixture)]
  for p in self.patches:p.start();self.addCleanup(p.stop)
  self.b=OperationBudget(OP);self.store=i.FixedStore(self.b);self.w=i.Workflow(self.store,fixtures.SCHEMA,clock=self.clock)
 def open_fixture(self):
  parent=self.b.open(str(self.root),c.D);fd=self.b.open('authority',c.D,dir_fd=parent);return [(None,None,parent,self.b.sig(parent)),(parent,'authority',fd,self.b.sig(fd))]
 def tearDown(self):self.store.close();self.tmp.cleanup()
 @contextlib.contextmanager
 def fixture_location(self):
  # Explicit synthetic schema/profile. Never name production while measuring /tmp.
  saved_doc,saved_raw,saved_schema=self.doc,self.raw,self.w.schema
  schema=copy.deepcopy(fixtures.SCHEMA);schema['properties']['deployment']['properties']['root']['const']=str(self.repo)
  self.doc=copy.deepcopy(self.doc);self.doc['deployment']['root']=str(self.repo);self.raw=c.canonical(self.doc);self.w.schema=schema
  root=self.repo.stat();chain=[pathlib.Path('/'),*list(reversed(self.repo.parents))[1:]]
  parents=tuple((p.stat().st_dev,p.stat().st_ino,p.stat().st_uid,p.stat().st_gid,stat.S_IMODE(p.stat().st_mode)) for p in chain)
  profile=i.location.Location(str(self.repo),root.st_dev,root.st_ino,root.st_uid,root.st_gid,stat.S_IMODE(root.st_mode),parents)
  try:
   with patch.object(i.location,'APPROVED_LOCATION',profile),patch.object(fixtures,'SCHEMA',schema):yield profile
  finally:self.doc,self.raw,self.w.schema=saved_doc,saved_raw,saved_schema
 def auth(self,scope,**changes):
  a={'format':'sysethic-attestation-authorization-v1','operation_id':OP,'scope':scope,'issued_at_utc':NOW.isoformat(),'expires_at_utc':(NOW+datetime.timedelta(seconds=300)).isoformat(),'attestation_sha256':c.sha(self.raw),'reference_sha256':self.doc['authority']['approved_reference_bundle_sha256'],'policy_sha256':'a'*64,'nonce':'b'*64,'caller':{'pid':4242,'uid':996,'gid':987,'start_ticks':1234,'unit':'saaoe-qualification-capture.service','invocation_id':'a'*32,'cgroup':'/system.slice/saaoe-qualification-capture.service','job_id':1,'job_path':'/org/freedesktop/systemd1/job/1'},'capture_authorization':None};a.update(changes);raw=c.canonical(a);path=self.storage/(OP+'.'+scope+'.authorization.json');path.write_bytes(raw);path.chmod(0o600);return a,c.sha(raw)
 def publish(self):a,h=self.auth('publish-attestation-only');return self.w.publish(OP,h,self.raw)
 def test_publish(self):self.assertEqual(self.publish()['sha256'],c.sha(self.raw))
 def test_no_authorization(self):
  with self.assertRaises(FileNotFoundError):self.w.publish(OP,'a'*64,self.raw)
 def test_scope_isolation(self):
  a,h=self.auth('capture-with-existing-attestation-only')
  with self.assertRaises(FileNotFoundError):self.w.publish(OP,h,self.raw)
 def test_duplicate_publication(self):
  self.publish()
  with self.assertRaises((OSError,c.Reject)):self.publish()
 def test_expired(self):
  a,h=self.auth('publish-attestation-only',expires_at_utc=(NOW-datetime.timedelta(seconds=1)).isoformat())
  with self.assertRaises(c.Reject):self.w.publish(OP,h,self.raw)
 def test_wrong_operation(self):
  a,h=self.auth('publish-attestation-only',operation_id='2'*32)
  with self.assertRaises(c.Reject):self.w.publish(OP,h,self.raw)
 def test_wrong_authorization_hash(self):
  self.auth('publish-attestation-only')
  with self.assertRaises(c.Reject):self.w.publish(OP,'f'*64,self.raw)
 def test_substituted_attestation(self):
  a,h=self.auth('publish-attestation-only');d=copy.deepcopy(self.doc);d['reference']['commit']='b'*40
  with self.assertRaises(c.Reject):self.w.publish(OP,h,c.canonical(d))
 def test_unbounded_expiry(self):
  a,h=self.auth('publish-attestation-only',expires_at_utc=(NOW+datetime.timedelta(seconds=301)).isoformat())
  with self.assertRaises(c.Reject):self.w.publish(OP,h,self.raw)
 def test_fsync_failure_burns_claim(self):
  a,h=self.auth('publish-attestation-only')
  with patch.object(os,'fsync',side_effect=OSError('injected')):
   with self.assertRaises(OSError):self.w.publish(OP,h,self.raw)
  self.assertTrue((self.storage/(OP+'.publication.budget-reserved.json')).exists())
  with self.assertRaises(c.Reject):self.w.publish(OP,h,self.raw)
 def test_interrupted_publication(self):
  a,h=self.auth('publish-attestation-only')
  with patch.object(c,'rename_noreplace',side_effect=InterruptedError('injected')):
   with self.assertRaises(InterruptedError):self.w.publish(OP,h,self.raw)
  self.assertTrue((self.storage/(OP+'.building')).exists())
 def test_arbitrary_root_not_argument(self):
  with self.assertRaises(TypeError):i.FixedStore(self.b,root='/tmp')
 def test_root_replaced(self):
  self.storage.rename(self.root/'old');self.storage.mkdir()
  with self.assertRaises(c.Reject):self.store.check()
 def test_symlink_root_replacement(self):
  self.storage.rename(self.root/'old');os.symlink(self.root/'old',self.storage)
  with self.assertRaises(c.Reject):self.store.check()
 def test_authorization_symlink(self):
  a,h=self.auth('publish-attestation-only');p=self.storage/(OP+'.publish-attestation-only.authorization.json');p.rename(self.storage/'original');os.symlink('original',p)
  with self.assertRaises(OSError):self.w.publish(OP,h,self.raw)
 def test_shared_budget_stages(self):
  before=self.b.used['metadata'];self.publish();after=self.b.used['metadata'];self.assertGreater(after,before);fd,raw=self.store.open_attestation(OP,c.sha(self.raw));self.b.close(fd);self.assertGreater(self.b.used['metadata'],after)
 def test_metadata_exhaustion(self):
  self.auth('publish-attestation-only');self.b.charge('metadata',self.b.limits.metadata-self.b.used['metadata'])
  with self.assertRaises(c.Reject):self.store._read(OP+'.publish-attestation-only.authorization.json')
 def test_nested_session(self):
  with self.b.session('preflight'):
   with self.assertRaises(c.Reject):
    with self.b.session('postcapture'):pass
 def test_session_cannot_reset(self):
  with self.b.session('preflight'):self.b.charge('metadata',10)
  with self.assertRaises(c.Reject):
   with self.b.session('preflight'):pass
 def test_failed_session_poison(self):
  with self.assertRaises(OSError):
   with self.b.session('preflight'):raise OSError('synthetic')
  with self.assertRaises(c.Reject):self.b.check()
 def test_ordinary_budget_rejected(self):
  with self.assertRaises(c.Reject):i.FixedStore(c.Budget())
 def test_counter_reset_rejected(self):
  with self.assertRaises(TypeError):self.b.used['metadata']=0
 def test_reinitialize_rejected(self):
  with self.assertRaises(c.Reject):self.b.__init__(OP)
 def test_limit_reset_rejected(self):
  with self.assertRaises(AttributeError):self.b.limits=c.Limits()
 def test_pub_uncertain_not_consumable(self):
  self.publish();(self.storage/(OP+'.publish-attestation-only.complete.json')).unlink()
  with self.assertRaises(FileNotFoundError):self.store.open_attestation(OP,c.sha(self.raw))
 def test_new_context_does_not_reset_claim(self):
  self.publish();other=OperationBudget(OP)
  with self.assertRaises(OSError):i.FixedStore(other)
 def test_owner_restart_after_uncertainty_rejected(self):
  other=OperationBudget(OP)
  with self.assertRaises(OSError):i.FixedStore(other)
 def test_root_stage_limit(self):
  with self.assertRaises(c.Reject):
   with self.b.root_stage('publication'):self.b.charge('metadata',16*1024*1024+1)
 def test_independent_nested_reader_exhausts_same_owner(self):
  before=self.b.used['metadata'];self.b.charge('metadata',self.b.limits.metadata-before-1)
  with self.assertRaises(c.Reject):self.store.check()
 def test_plain_context_cannot_verify(self):
  with self.assertRaises(c.Reject):c.Verifier(str(self.repo),self.doc['records'],link_policy={},budget=c.Budget())
 def test_untracked_venv_link_remains_denied(self):
  (self.repo/'venv').mkdir();os.symlink('lib',self.repo/'venv/lib64')
  with self.assertRaises(c.Reject):
   with self.b.session('preflight'):c.Verifier(str(self.repo),self.doc['records'],link_policy={},budget=self.b).verify()
 def v2(self):
  return {'format':'sysethic-coordinated-authorization-v2','operation_id':OP,'scope':'one-capture-local-qualification-and-specification-only','authorized_at_utc':NOW.isoformat(),'expires_at_utc':(NOW+datetime.timedelta(seconds=300)).isoformat(),'uploader_key_name':'sysethic-production-uploader-synthetic','uploader_key_id_sha256':'a'*64,'uploader_expiration_utc':(NOW+datetime.timedelta(days=1)).isoformat(),'service_invocation_id':self.doc['deployment']['source_service_invocation_id'],'source_binding_verified_at_utc':NOW.isoformat()}
 @synthetic_location
 def test_capture_binds_existing_attestation(self):
  self.publish();a,h=self.auth('capture-with-existing-attestation-only',capture_authorization=self.v2());r=self.w.capture_preflight(OP,h);self.assertFalse(r['transport_authorized'])
 def test_capture_not_creation(self):
  a,h=self.auth('capture-with-existing-attestation-only',capture_authorization=self.v2())
  with self.assertRaises(FileNotFoundError):self.w.capture_preflight(OP,h)
 def test_capture_wrong_operation(self):
  self.publish();v=self.v2();v['operation_id']='2'*32;a,h=self.auth('capture-with-existing-attestation-only',capture_authorization=v)
  with self.assertRaises(c.Reject):self.w.capture_preflight(OP,h)
 def test_stale_capture(self):
  self.publish();v=self.v2();v['source_binding_verified_at_utc']=(NOW-datetime.timedelta(seconds=61)).isoformat();a,h=self.auth('capture-with-existing-attestation-only',capture_authorization=v)
  with self.assertRaises(i.legacy.w.Stop):self.w.capture_preflight(OP,h)
 def test_transport_scope_rejected(self):
  a,h=self.auth('publish-attestation-only');a['scope']='transport';raw=c.canonical(a)
  with self.assertRaises(c.Reject):i.authorization(raw,c.sha(raw),OP,'transport',self.clock)
 def test_wrong_nonce_delivery(self):
  self.publish();auth,h=self.auth('deliver-preflight-only');left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
  try:
   right.send(c.canonical({'operation_id':OP,'authorization_sha256':h,'nonce':'f'*64}))
   with patch.object(i.Manager,'verify',return_value=True):
    with self.assertRaises(c.Reject):self.w.deliver(left,OP,h,'preflight')
   self.assertFalse((self.storage/(OP+'.deliver-preflight-only.consumed.json')).exists())
  finally:left.close();right.close()
 def test_forged_caller_does_not_reserve(self):
  self.publish();auth,h=self.auth('deliver-preflight-only');left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
  try:
   with patch.object(i.Manager,'verify',side_effect=c.Reject('caller_provenance')):
    with self.assertRaises(c.Reject):self.w.deliver(left,OP,h,'preflight')
   self.assertFalse((self.storage/(OP+'.delivery-preflight.budget-reserved.json')).exists())
  finally:left.close();right.close()
 def test_cross_operation_request(self):
  self.publish();auth,h=self.auth('deliver-preflight-only');left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
  try:
   right.send(c.canonical({'operation_id':'2'*32,'authorization_sha256':h,'nonce':auth['nonce']}))
   with patch.object(i.Manager,'verify',return_value=True):
    with self.assertRaises(c.Reject):self.w.deliver(left,OP,h,'preflight')
  finally:left.close();right.close()
 def test_delivery_replay(self):
  self.publish();auth,h=self.auth('deliver-preflight-only');left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
  try:
   right.send(c.canonical({'operation_id':OP,'authorization_sha256':h,'nonce':auth['nonce']}))
   with patch.object(i.Manager,'verify',return_value=True):self.w.deliver(left,OP,h,'preflight')
   with self.assertRaises(c.Reject):self.w.deliver(left,OP,h,'preflight')
  finally:left.close();right.close()
 def test_expiry_during_publication(self):
  auth,h=self.auth('publish-attestation-only');original=c._publish_at_trusted_fd
  def expire(*args,**kw):
   result=original(*args,**kw);self.w.clock=lambda:NOW+datetime.timedelta(seconds=301);return result
  with patch.object(c,'_publish_at_trusted_fd',side_effect=expire):
   with self.assertRaises(c.Reject):self.w.publish(OP,h,self.raw)
  self.assertTrue((self.storage/OP/'attestation.json').exists());self.assertFalse((self.storage/(OP+'.publish-attestation-only.complete.json')).exists())
 def test_after_rename_failure_incomplete(self):
  auth,h=self.auth('publish-attestation-only');original=c.rename_noreplace
  def interrupt(*args):original(*args);raise OSError('after rename')
  with patch.object(c,'rename_noreplace',side_effect=interrupt):
   with self.assertRaises(OSError):self.w.publish(OP,h,self.raw)
  with self.assertRaises(c.Reject):self.store.open_attestation(OP,c.sha(self.raw))
  self.assertFalse((self.storage/(OP+'.publish-attestation-only.complete.json')).exists())
 @synthetic_location
 def test_delivery_consumer(self):
  self.publish();auth,h=self.auth('deliver-preflight-only');expected={'operation_id':OP,'authorization_sha256':h,'attestation_sha256':auth['attestation_sha256'],'reference_sha256':auth['reference_sha256'],'policy_sha256':auth['policy_sha256'],'issued_at_utc':auth['issued_at_utc'],'expires_at_utc':auth['expires_at_utc'],'phase':'preflight','nonce':auth['nonce']};left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);errors=[]
  # Manager replies are synthetic here. Actual UID/GID transition is NOT claimed.
  def server():
   try:
    with patch.object(i.Manager,'verify',return_value=True):self.w.deliver(left,OP,h,'preflight')
   except Exception as e:errors.append(repr(e))
   finally:left.close()
  t=threading.Thread(target=server);t.start();worker=OperationBudget(OP)
  try:r=i.Consumer(worker,fixtures.SCHEMA,expected,clock=self.clock).run(right,deployment_root=str(self.repo),link_policy={});self.assertEqual(r['records'],1)
  finally:right.close();t.join(6)
  self.assertEqual(errors,[]);self.assertFalse(t.is_alive())
if __name__=='__main__':unittest.main(verbosity=2)
