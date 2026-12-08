"""Real disposable SQLite/release bundles; root capsule ownership modeled only."""
import unittest,sys,pathlib,os,json,datetime,subprocess,contextlib,io,copy
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_workflow as fixtures
import captured_qualification as q
import gate1_completion as completion
import privileged_dispatcher as dispatcher
import workflow_common as w
from operation_budget import OperationBudget
class Captured(unittest.TestCase):
 def setUp(self):
  self.f=fixtures.WorkflowTests('test_complete_synthetic_state_machine_and_unchanged_v3_compatibility');self.f.setUp();self.addCleanup(self.f.doCleanups)
  self.enterContext(patch.object(q,'ROOT_UID',os.getuid()));self.enterContext(patch.object(q,'ROOT_GID',os.getgid()))
  paths=set(fixtures.o.recovery.RELEASE_PATHS);existing={p.relative_to(self.f.repo).as_posix() for p in self.f.repo.rglob('*') if p.is_file() and p.relative_to(self.f.repo).as_posix() in paths}
  for name in sorted(paths-existing)[:36-len(existing)]:
   path=self.f.repo/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('# synthetic release fixture\n')
  subprocess.run(['/usr/bin/git','-C',str(self.f.repo),'add','.'],check=True,capture_output=True);subprocess.run(['/usr/bin/git','-C',str(self.f.repo),'-c','user.name=Fixture','-c','user.email=f@example.invalid','commit','-qm','complete release fixture'],check=True,capture_output=True)
  commit=subprocess.check_output(['/usr/bin/git','-C',str(self.f.repo),'rev-parse','HEAD']).decode().strip();self.enterContext(patch.dict(w.PRODUCTION,commit=commit));self.enterContext(patch.object(fixtures.semantics,'COMMIT',commit))
  self.workspace=self.f.output/('.qualification-'+self.f.op);self.workspace.mkdir(mode=0o700);self.capture=self.workspace/'capture';self.capture.mkdir(mode=0o700);self.budget=OperationBudget(self.f.op);self.start=w.now().isoformat();w.publish_json(self.workspace/'started.json',{'operation_id':self.f.op,'backup_started_at_utc':self.start,'source':dict(w.PRODUCTION),'unit':w.CAPTURE_UNIT,'automatic_retry_authorized':False})
  self.f.adapter.capture(self.capture,w.CAPTURE_UNIT,self.start);self.bundle=next(self.capture.iterdir());m=w.read_json(self.bundle/'manifest.json');m['versions']=json.loads((P/'test-fixtures/approved-application-inventory.json').read_bytes())['versions'];(self.bundle/'manifest.json').write_text(json.dumps(m));verified=self.f.adapter.verify(self.bundle);end=w.now().isoformat()
  self.proof={'format':'sysethic-root-captured-evidence-v1','operation_id':self.f.op,'source':dict(w.PRODUCTION),'backup_started_at_utc':self.start,'capture_completed_at_utc':end,'boot_id':self.f.adapter.journal_boot_id,'unit':w.CAPTURE_UNIT,'pid':12345,'invocation_id':'c'*32,'bundle_id':self.bundle.name,'artifact_sha256':w.bundle_hashes(self.bundle),'journal_rows':self.f.adapter.journal(w.CAPTURE_UNIT,self.start,end),'verification':verified,'local_verified_at_utc':w.now().isoformat(),'transport_execution_authorized':False,'source_service_invocation_id':'b'*32,'attestation_sha256':'1'*64,'reference_sha256':'2'*64,'application_versions':m['versions'],'release_files':m['release_files'],'operation_budget':{'started_monotonic_ns':int(self.budget.start*1000000000),'deadline_monotonic_ns':self.budget.deadline_ns,'used':{k:self.budget.used[k] for k in ('metadata','content','directories','namespace','tracked','symlinks')}}};self.assertEqual(len(m['release_files']),36);self.path=self.f.root/'root-capsule';self.fd=None;self.addCleanup(self.close)
 def close(self):
  if self.fd is not None:os.close(self.fd);self.fd=None
 def write(self):
  self.close();raw=(json.dumps(self.proof,sort_keys=True)+'\n').encode();self.path.write_bytes(raw);self.path.chmod(0o600);self.fd=os.open(self.path,os.O_RDONLY);return w.digest(raw)
 def finish(self,**kw):return q.finish({'operation_id':self.f.op},self.fd,self.write() if self.fd is None else w.sha(self.path),binding_check=self.f.actor,preflight=lambda:True,**kw)
 def call(self,**kw):digest=self.write();return q.finish({'operation_id':self.f.op},self.fd,digest,binding_check=self.f.actor,preflight=lambda:True,**kw)
 def test_exact_captured_qualification_and_v3_specification(self):
  pub=self.call();gen=self.f.generate(pub);self.assertFalse(gen['transport_execution_authorized']);self.assertEqual(self.f.adapter.calls,1);self.assertEqual(gen['specification']['backup_started_at_utc'],self.start);self.assertTrue((self.workspace/'qualification-claim.json').exists())
 def test_no_second_capture_method_exists(self):self.assertFalse(hasattr(q,'capture'))
 def test_duplicate_completion_denied(self):
  self.call()
  with self.assertRaises(w.Stop):self.call()
 def test_wrong_operation(self):
  self.proof['operation_id']='f'*32
  with self.assertRaises(w.Stop):self.call()
 def test_wrong_invocation(self):
  self.proof['invocation_id']='f'*32
  with self.assertRaises(w.Stop):self.call()
 def test_wrong_worker_pid(self):
  self.proof['pid']=98765
  with self.assertRaises(w.Stop):self.call()
 def test_missing_journal(self):
  self.proof['journal_rows']=[]
  with self.assertRaises(w.Stop):self.call()
 def test_stale_original_start(self):
  self.proof['backup_started_at_utc']=(w.now()-datetime.timedelta(seconds=901)).isoformat()
  with self.assertRaises(w.Stop):self.call()
 def test_bad_verification(self):
  self.proof['verification']['integrity']='bad'
  with self.assertRaises(w.Stop):self.call()
 def test_changed_start_file(self):
  d=w.read_json(self.workspace/'started.json');d['backup_started_at_utc']=w.now().isoformat();(self.workspace/'started.json').write_text(json.dumps(d))
  with self.assertRaises(w.Stop):self.call()
 def test_changed_bundle(self):
  with (self.bundle/'database.sqlite3').open('ab') as f:f.write(b'mutated')
  with self.assertRaises(w.Stop):self.call()
 def test_wrong_package_order(self):
  self.proof['application_versions']['packages'].reverse()
  with self.assertRaises(w.Stop):self.call()
 def test_changed_version(self):
  self.proof['application_versions']['packages'][0][1]='99'
  with self.assertRaises(w.Stop):self.call()
 def test_wrong_release_count(self):
  self.proof['release_files'].pop(next(iter(self.proof['release_files'])))
  with self.assertRaises(w.Stop):self.call()
 def test_unsupported_transport_authority(self):
  self.proof['transport_execution_authorized']=True
  with self.assertRaises(w.Stop):self.call()
 def test_symlink_bundle_rejected(self):
  target=self.capture/'saved';self.bundle.rename(target);self.bundle.symlink_to(target.name)
  with self.assertRaises(w.Stop):self.call()
 def test_interruption_after_rename_preserves_uncertainty(self):
  def crash(stage):
   if stage=='after_publication':raise OSError('fixture interruption')
  with self.assertRaises(OSError):self.call(hook=crash)
  self.assertTrue((self.workspace/'failure.json').exists());self.assertTrue((w.SNAPSHOTS/self.proof['bundle_id']).is_dir())
  with self.assertRaises(w.Stop):self.call()
 def test_writable_capsule_fd_rejected(self):
  digest=self.write();fd=os.open(self.path,os.O_RDWR)
  try:
   with self.assertRaises(w.Stop):q.read_capsule(fd,digest)
  finally:os.close(fd)
 def test_wrong_capsule_digest(self):
  self.write()
  with self.assertRaises(w.Stop):q.read_capsule(self.fd,'0'*64)
 def test_captured_rpc_cannot_recapture(self):
  protocol=dispatcher.Protocol(object(),captured=True);self.assertTrue(protocol.handle({'method':'PREFLIGHT','args':[]}));self.assertEqual(protocol.phase,'VERIFIED')
  with self.assertRaises(w.Stop):protocol.handle({'method':'CAPTURE','args':['ignored',w.CAPTURE_UNIT,self.start]})
 def test_observed_backend_denies_capture(self):
  backend=completion.Observed({'operation_id':self.f.op},self.proof,lambda *args:True)
  with self.assertRaises(w.Stop):backend.capture()
if __name__=='__main__':unittest.main(verbosity=2)
