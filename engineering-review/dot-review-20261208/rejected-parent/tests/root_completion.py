"""Actual root/UID996 completion and adoption on synthetic /tmp data only.
No PID1 provenance, production source, B2 or systemd runtime is tested here.
"""
import os,sys,pathlib,json,unittest,datetime,copy
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_captured_qualification as fixtures
import gate1_completion as g
import captured_qualification as q
import capture_session as cs
import workflow_common as w
def refresh_synthetic_actor_journal(fixture,uid,gid):
 # Fixture-only: generate rows after selecting the actual child identity.
 # Preserve captured timestamps, manager provenance, PID and invocation.
 w.require((w.WORKER_UID,w.WORKER_GID)==(uid,gid),'fixture_actor_identity_mismatch')
 fixture.proof['journal_rows']=fixture.f.adapter.journal(w.CAPTURE_UNIT,fixture.start,fixture.proof['capture_completed_at_utc'])

@unittest.skipUnless(os.geteuid()==os.getegid()==0,'Requires authorized disposable privileged fixture execution')
class RootCompletion(unittest.TestCase):
 def test_actual_actor_qualification_and_root_adoption(self):
  fixture=fixtures.Captured('test_exact_captured_qualification_and_v3_specification');fixture.setUp();self.addCleanup(fixture.doCleanups);f=fixture.f;self.enterContext(patch.object(w,'WORKER_UID',996));self.enterContext(patch.object(w,'WORKER_GID',987));self.enterContext(patch.object(g.dispatcher,'OFFHOST_ROOT',f.sealed));f.root.chmod(0o755)
  for root in (f.output,w.DRAFT_ROOT,w.INBOX_ROOT,w.ATTEMPTS,f.sealed):
   os.chown(root,996,987);root.chmod(0o700)
   for path in root.rglob('*'):os.chown(path,996,987,follow_symlinks=False)
  self.assertEqual((w.ATTEMPTS.stat().st_uid,w.ATTEMPTS.stat().st_gid,w.ATTEMPTS.stat().st_mode&0o777),(996,987,0o700));self.assertEqual(list(w.ATTEMPTS.iterdir()),[])
  refresh_synthetic_actor_journal(fixture,996,987)
  proof_sha=fixture.write();current=w.timestamp(fixture.start);auth={'format':'sysethic-coordinated-authorization-v2','operation_id':f.op,'scope':'one-capture-local-qualification-and-specification-only','authorized_at_utc':(current-datetime.timedelta(seconds=1)).isoformat(),'expires_at_utc':(current+datetime.timedelta(seconds=240)).isoformat(),'uploader_key_name':'sysethic-production-uploader-SYNTHETIC','uploader_key_id_sha256':w.digest(b'SYNTHETIC_ID'),'uploader_expiration_utc':(current+datetime.timedelta(hours=24)).isoformat(),'service_invocation_id':'b'*32,'source_binding_verified_at_utc':(current-datetime.timedelta(seconds=1)).isoformat()};path=f.root/'root-auth.json';path.write_text(json.dumps(auth));path.chmod(0o600);fd=os.open(path,os.O_RDONLY)
  b=cs.root_budget(f.op);b.start=fixture.budget.start;b.restrict_deadline_ns(min(b.deadline_ns,fixture.budget.deadline_ns))
  try:result=g.complete(fd,w.sha(path),fixture.fd,proof_sha,budget=b,offhost=__import__('test_workflow').o,context_check=lambda *args:True)
  finally:os.close(fd)
  self.assertEqual(result['status'],'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED');self.assertFalse(result['transport_execution_authorized']);root_spec=pathlib.Path(result['root_specification']['specification_path']);actor_spec=pathlib.Path(result['actor_handoff']['actor_specification_path']);self.assertEqual((root_spec.stat().st_uid,root_spec.stat().st_gid),(0,0));self.assertEqual((actor_spec.stat().st_uid,actor_spec.stat().st_gid),(996,987));self.assertEqual(root_spec.read_bytes(),actor_spec.read_bytes());self.assertEqual(f.adapter.calls,1)
 def test_actor_cannot_modify_root_capsule(self):
  import tempfile
  with tempfile.TemporaryDirectory(prefix='sysethic-root-capsule-') as directory:
   root=pathlib.Path(directory);root.chmod(0o755);path=root/'authority';path.write_bytes(b'root-authority');path.chmod(0o600);pid=os.fork()
   if pid==0:
    try:
     os.setgroups([]);os.setgid(987);os.setuid(996)
     try:fd=os.open(path,os.O_WRONLY)
     except PermissionError:os._exit(0)
     os.close(fd);os._exit(1)
    except BaseException:os._exit(2)
   _,status=os.waitpid(pid,0);self.assertEqual(status,0);self.assertEqual(path.read_bytes(),b'root-authority')
if __name__=='__main__':unittest.main(verbosity=2)
