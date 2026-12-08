"""Private verification copy and observation on real synthetic bundle bytes.
Root ownership, source/PID1 origin and helper installation path are modeled.
"""
import sys,pathlib,os,types,unittest,copy,json
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_captured_qualification as fixtures
import completion_observer as observer
import capture_session as cs
import workflow_common as w
class Observer(unittest.TestCase):
 def setUp(self):
  self.case=fixtures.Captured('test_exact_captured_qualification_and_v3_specification');self.case.setUp();self.addCleanup(self.case.doCleanups);self.f=self.case.f;self.b=cs.root_budget(self.f.op);self.b.start=self.case.budget.start;self.b.restrict_deadline_ns(min(self.b.deadline_ns,self.case.budget.deadline_ns));self.storage=self.f.root/'authority';self.storage.mkdir(mode=0o700);self.fd=os.open(self.storage,os.O_RDONLY|os.O_DIRECTORY);self.addCleanup(os.close,self.fd);self.enterContext(patch.object(observer,'ROOT_UID',os.getuid()));self.enterContext(patch.object(observer,'ROOT_GID',os.getgid()));self.enterContext(patch.object(observer.directories,'AUTH_UID',os.getuid()));self.enterContext(patch.object(observer.directories,'AUTH_GID',os.getgid()));self.enterContext(patch.object(observer.a,'STORAGE',str(self.storage)));self.auth={'service_invocation_id':self.case.proof['source_service_invocation_id']};p=self.case.proof
  self.ticket={'capture_preflight_receipt':{'authorization_v2':self.auth},'attestation_sha256':p['attestation_sha256'],'reference_sha256':p['reference_sha256'],'budget_started_monotonic_ns':int(self.b.start*1000000000)};self.start={'operation_id':self.f.op,'backup_started_at_utc':p['backup_started_at_utc']};mapping={self.f.op+'.capture-ticket.json':self.ticket,self.f.op+'.capture-start.json':self.start}
  self.authority=types.SimpleNamespace(b=self.b,auth=self.auth,authorization_sha256='a'*64,store=types.SimpleNamespace(fd=self.fd,check=lambda:None,_read=lambda name,*args:observer.c.canonical(mapping[name])),_guard=self.b.check,context=lambda *args:True);self.runtime={'authorization_v2_sha256':'a'*64,'pid':p['pid'],'invocation_id':p['invocation_id'],'unit_result':{'ActiveState':'inactive','MainPID':'0','Result':'success','ExecMainStatus':'0','InvocationID':p['invocation_id']}}
  self.reference={'reference':{'commit':p['source']['commit']},'release_reference':{'members':[{'path':name,'sha256':digest,'size_bytes':(self.f.repo/name).stat().st_size} for name,digest in p['release_files'].items()]}}
  def open_attestation(*args):self.b.charge('fds',1);return os.open('/dev/null',os.O_RDONLY),observer.c.canonical(self.reference)
  self.authority.store.open_attestation=open_attestation
  self.enterContext(patch.object(observer,'journal_rows',return_value=p['journal_rows']));self.enterContext(patch.object(observer.gate1_completion,'current_boot_id',return_value=p['boot_id']));self.enterContext(patch.object(observer.isolated_verify,'run',side_effect=lambda authority,path:__import__('test_workflow').o.recovery.verify(path)))
 def run_observer(self):return observer.observe(self.authority,self.runtime,self.case.proof['application_versions'])
 def test_real_private_copy_and_supported_local_verify(self):
  result=self.run_observer();self.assertEqual(result['artifact_sha256'],self.case.proof['artifact_sha256']);self.assertEqual(result['bundle_id'],self.case.bundle.name);clone=self.storage/(self.f.op+'.verification')/self.case.bundle.name;self.assertEqual((clone/'database.sqlite3').read_bytes(),(self.case.bundle/'database.sqlite3').read_bytes());self.assertEqual(self.b.used['fds'],0)
 def test_symlink_artifact_rejected_before_copy(self):
  path=self.case.bundle/'manifest.json';path.unlink();path.symlink_to(self.f.root/'recipient')
  with self.assertRaises(w.Stop):self.run_observer()
 def test_interrupted_verification_not_retried(self):
  with patch.object(observer.isolated_verify,'run',side_effect=OSError('fixture verifier unavailable')):
   with self.assertRaises(OSError):self.run_observer()
  with self.assertRaises(FileExistsError):self.run_observer()
 def test_wrong_versions_rejected(self):
  versions=copy.deepcopy(self.case.proof['application_versions']);versions['packages'][0][1]='other'
  with self.assertRaises(w.Stop):observer.observe(self.authority,self.runtime,versions)
 def test_failed_unit_prevents_verification_copy(self):
  self.runtime['unit_result']['ExecMainStatus']='1'
  with self.assertRaises(w.Stop):self.run_observer()
  self.assertEqual(list(self.storage.iterdir()),[])
 def test_changed_invocation_prevents_copy(self):
  self.runtime['unit_result']['InvocationID']='f'*32
  with self.assertRaises(w.Stop):self.run_observer()
  self.assertEqual(list(self.storage.iterdir()),[])
 def test_read_store_has_no_authority_issuing_methods(self):
  for method in ('claim','load','complete','publish','reserve_stage'):self.assertFalse(hasattr(observer.ReadStore,method))
if __name__=='__main__':unittest.main(verbosity=2)
