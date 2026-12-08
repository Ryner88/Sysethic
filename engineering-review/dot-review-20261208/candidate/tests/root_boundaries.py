"""Disposable real ownership and fork/UID tests; not a systemd qualification."""
import os,sys,pathlib,tempfile,unittest,hashlib,json,select,signal,resource,copy
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_attested_release as f
c=f.c;ar=f.ar;location=f.location;OperationBudget=f.OperationBudget
class RootBoundaries(unittest.TestCase):
 def setUp(self):self.assertEqual((os.geteuid(),os.getegid()),(0,0))
 def check_denied(self,mode=0o600,owner=None,writable=False):
  with tempfile.TemporaryDirectory(prefix='sysethic-root-descriptor-fixture-') as d:
   path=pathlib.Path(d)/'data';path.write_bytes(b'{}');path.chmod(mode)
   if owner:os.chown(path,*owner)
   fd=os.open(path,os.O_RDWR if writable else os.O_RDONLY)
   try:
    with self.assertRaises(c.Reject):c.readonly_bytes(fd,OperationBudget(f.OP),uid=0,gid=0)
   finally:os.close(fd)
 def test_actor_owned_descriptor_not_authority(self):self.check_denied(owner=(996,987))
 def test_world_readable_root_data_not_private_authority(self):self.check_denied(mode=0o644)
 def test_root_write_descriptor_denied(self):self.check_denied(writable=True)
 def test_real_actor_root_fd_and_one_snapshot(self):
  case=f.ReleaseTests('test_pinned_helper_one_real_sqlite_backup');case.setUp();fd=readfd=writefd=None;pid=None
  try:
   case.root.chmod(0o755)
   for base in [case.repo,case.output,case.root/'data']:
    os.chown(base,996,987)
    for item in base.rglob('*'):os.chown(item,996,987,follow_symlinks=False)
   case.schema['properties']['deployment']['properties']['source_database']['properties']['uid']['const']=996;case.schema['properties']['deployment']['properties']['source_database']['properties']['gid']['const']=987
   doc=case.document();doc['deployment']['source_database']['uid']=996;doc['deployment']['source_database']['gid']=987;raw=c.canonical(doc);path=case.root/'root-input.json';path.write_bytes(raw);path.chmod(0o600);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW);anchors={'operation_id':f.OP,'attestation_sha256':c.sha(raw),'reference_sha256':doc['authority']['approved_reference_bundle_sha256'],'policy_sha256':doc['policy']['approved_policy_sha256'],'capture_authorization_sha256':'e'*64}
   readfd,writefd=os.pipe();pid=os.fork()
   if pid==0:
    try:
     os.close(readfd);os.setgroups([]);os.setgid(987);os.setuid(996);resource.setrlimit(resource.RLIMIT_NOFILE,(64,64));c.readonly_bytes=case.real_readonly
     denied=False
     try:probe=os.open(path,os.O_WRONLY);os.close(probe)
     except PermissionError:denied=True
     if not denied:raise RuntimeError('actor_can_open_authority_for_write')
     profile=lambda q:(q.stat().st_dev,q.stat().st_ino,q.stat().st_uid,q.stat().st_gid,q.stat().st_mode&0o7777)
     location.APPROVED_LOCATION=location.Location(str(case.repo),*profile(case.repo),tuple(profile(q) for q in reversed(case.repo.parents)));budget=OperationBudget(f.OP)
     def verify(phase,binding):
      with budget.session(phase):receipt=c.Verifier(str(case.repo),doc['records'],link_policy={},budget=budget,expected_location=location.APPROVED_LOCATION).verify()
      return {'binding':dict(binding),'verification':receipt,'budget':budget}
     view=ar.AttestedRelease(fd,case.schema,anchors=anchors,budget=budget,release_paths=case.helper.RELEASE_PATHS,authorize_phase=verify);os.close(fd);fd=None;case.b=budget;result=case.capture(view)
     if result['sqlite_backup_calls']!=1 or result['source_open_inode']['uid']!=996:raise RuntimeError('actor_snapshot_binding')
     record={'status':'ACTOR_FIXTURE_PASS','actual_uid':os.geteuid(),'actual_gid':os.getegid(),'supplementary_groups':os.getgroups(),'root_input_write_denied':denied,'sqlite_backup_calls':result['sqlite_backup_calls'],'source_inode':result['source_open_inode']['inode'],'packages':result['distribution_count'],'systemd_caller_tested':False,'delivery':'inherited_read_only_descriptor_not_systemd'};os.write(writefd,json.dumps(record).encode());os.close(writefd);os._exit(0)
    except BaseException as error:
     os.write(writefd,json.dumps({'status':'ACTOR_FIXTURE_FAILED','error_type':type(error).__name__,'reason':str(error)}).encode());os._exit(1)
   os.close(writefd);writefd=None;poll=select.poll();poll.register(readfd,select.POLLIN|select.POLLHUP)
   if not poll.poll(30000):os.kill(pid,signal.SIGKILL);os.waitpid(pid,0);pid=None;self.fail('actor fixture timed out')
   data=os.read(readfd,16384);got,status=os.waitpid(pid,0);pid=None;record=json.loads(data);self.assertEqual(status,0,record);self.assertEqual(record['actual_uid'],996);self.assertEqual(record['actual_gid'],987);self.assertEqual(record['packages'],28);self.assertEqual(record['sqlite_backup_calls'],1);self.assertEqual(path.read_bytes(),raw)
  finally:
   for handle in [fd,readfd,writefd]:
    if handle is not None:os.close(handle)
   if pid is not None:
    try:os.kill(pid,signal.SIGKILL)
    except ProcessLookupError:pass
    os.waitpid(pid,0)
   case.doCleanups()
if __name__=='__main__':unittest.main(verbosity=2)
