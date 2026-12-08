"""Explicit ROOT-ONLY synthetic adoption tests. Writes ONLY disposable /tmp data.

No production dispatcher, systemd service, credential or endpoint is invoked.
Run only with --run-isolated-privilege-tests after authenticating this package.
"""
import argparse,hashlib,json,os,pwd,socket,stat,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
if os.geteuid()==0:
    if not sys.flags.isolated:raise SystemExit('HOLD: use an isolated -I interpreter for privileged tests')
    current=Path(__file__);info=current.stat()
    if info.st_uid!=0 or info.st_gid!=0 or stat.S_IMODE(info.st_mode)!=0o600:
        raise SystemExit('HOLD: privileged tests require authenticated root-owned staging')
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'components'),str(Path(__file__).parent)]
import test_workflow as fixture
import privileged_adoption as a
import workflow_common as w

class PrivilegedAdoptionTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual((os.geteuid(),os.getegid()),(0,0),'actual root UID/GID required')
        actor=pwd.getpwnam('saaoe');self.uid,self.gid=actor.pw_uid,actor.pw_gid;self.assertGreater(self.uid,0)
        self.fixture=fixture.WorkflowTests('test_complete_synthetic_state_machine_and_unchanged_v3_compatibility');self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        f=self.fixture;self.assertTrue(f.root.is_relative_to('/tmp'));self.assertTrue(f.db.is_relative_to(f.root));self.root=f.root;self.op=f.op
        self.pub=f.produce();self.generated=f.generate(self.pub);self.approved_uploader=f.approved_uploader;self.start=w.read_json(self.pub['receipt_path'])['backup_started_at_utc'];self.expected={p.name:a.hashlib_file(p) for p in Path(self.pub['bundle_path']).iterdir() if p.name!='snapshot-qualification.json'}
        self.root.chmod(0o711)  # Traverse to actor inbox; all data directories stay 0700.
        for p in [w.DRAFT_ROOT,w.DRAFT_ROOT/self.op,*list((w.DRAFT_ROOT/self.op).iterdir()),w.INBOX_ROOT,Path(self.pub['bundle_path']),*list(Path(self.pub['bundle_path']).iterdir())]:os.chown(p,self.uid,self.gid)
        w.WORKER_UID,w.WORKER_GID=self.uid,self.gid
        self.sealed=a.seal_actor_specification(self.generated['specification_path'],self.generated['specification_sha256'],self.op,start_bound=self.start,expected_artifacts=self.expected,approved_uploader=self.approved_uploader,context_check=lambda:True)
        self.source=Path(self.sealed['specification_path']);self.sha=self.sealed['specification_sha256']
    def authority_sha(self):
        # Root authority and actor artifacts are different ownership domains.
        # Reuse the strict root descriptor reader, never relax actor hashing.
        directory=a._directory(self.source.parent,0,0)
        try:
            raw,_=a._read(directory,self.source.name,0,0)
            a._same_path(self.source.parent,directory,0,0)
            return w.digest(raw)
        finally:os.close(directory)
    def test_actor_hash_rejects_root_authority(self):
        with self.assertRaisesRegex(w.Stop,'artifact_owner_or_size'):
            a.hashlib_file(self.source)
        self.assertEqual(self.authority_sha(),self.sha)
    def adopt(self,**kwargs):return a.handoff_to_actor(str(self.source),self.sha,self.op,start_bound=self.start,expected_artifacts=self.expected,approved_uploader=self.approved_uploader,context_check=lambda:True,**kwargs)
    def test_actual_root_source_and_actor_uid_gid_read_access(self):
        self.assertEqual((self.source.stat().st_uid,self.source.stat().st_gid),(0,0));result=self.adopt();copy=Path(result['actor_specification_path'])
        self.assertEqual((copy.stat().st_uid,copy.stat().st_gid,stat.S_IMODE(copy.stat().st_mode)),(self.uid,self.gid,0o600));self.assertEqual(a.hashlib_file(copy),self.sha)
        code="""import hashlib,json,os,sys
from pathlib import Path
actor=Path(sys.argv[1]);authority=Path(sys.argv[2]);content=actor.read_bytes()
try:authority.read_bytes();denied=False
except PermissionError:denied=True
print(json.dumps({'uid':os.geteuid(),'gid':os.getegid(),'groups':os.getgroups(),'sha256':hashlib.sha256(content).hexdigest(),'root_authority_access_denied':denied}))
"""
        run=subprocess.run(['/usr/bin/python3.12','-I','-S','-B','-c',code,str(copy),str(self.source)],user=self.uid,group=self.gid,extra_groups=[],capture_output=True,text=True,check=True,timeout=10,cwd=self.root,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
        value=json.loads(run.stdout);self.assertEqual((value['uid'],value['gid']),(self.uid,self.gid));self.assertEqual(value['groups'],[]);self.assertEqual(value['sha256'],self.sha);self.assertTrue(value['root_authority_access_denied'])
    def test_wrong_source_owner(self):
        os.chown(self.source,self.uid,0)
        with self.assertRaises(w.Stop):self.adopt()
    def test_wrong_source_group(self):
        os.chown(self.source,0,self.gid)
        with self.assertRaises(w.Stop):self.adopt()
    def test_wrong_source_mode(self):
        self.source.chmod(0o644)
        with self.assertRaises(w.Stop):self.adopt()
    def test_changed_source_hash(self):
        with self.source.open('ab') as f:f.write(b' ')
        with self.assertRaises(w.Stop):self.adopt()
    def test_occupied_destination_never_replaced(self):
        self.adopt();before=a.hashlib_file(w.INBOX_ROOT/self.op/'operation.json')
        with self.assertRaises(FileExistsError):self.adopt()
        self.assertEqual(a.hashlib_file(w.INBOX_ROOT/self.op/'operation.json'),before)
    def test_destination_substitution_race_fails_closed(self):
        original=w.INBOX_ROOT/self.op;replacement=self.root/'substituted-inbox'
        def hook(stage):
            if stage=='destination_created':
                original.rename(replacement);original.mkdir(mode=0o700);os.chown(original,self.uid,self.gid)
        with self.assertRaises(w.Stop):self.adopt(hook=hook)
        self.assertEqual(list(original.iterdir()),[]);self.assertEqual(self.authority_sha(),self.sha)
    def test_preopen_replacement_rejected_without_metadata_change(self):
        stage=self.source.parent/'actor-handoff';replacement=self.root/'actor-replacement';replacement.mkdir(mode=0o755);os.chown(replacement,self.uid,self.gid);before=replacement.stat()
        def hook(event):
            if event=='created_before_open':
                stage.rename(self.root/'retained-root-stage');replacement.rename(stage)
        with self.assertRaises(w.Stop):self.adopt(hook=hook)
        after=stage.stat();self.assertEqual((before.st_uid,before.st_gid,before.st_mode,before.st_ino),(after.st_uid,after.st_gid,after.st_mode,after.st_ino));self.assertEqual(list(stage.iterdir()),[]);self.assertFalse((w.INBOX_ROOT/self.op).exists())
    def test_actor_cannot_replace_private_creation_parent(self):
        stage=self.source.parent/'actor-handoff'
        def hook(event):
            if event=='created_before_open':
                code="import os,sys;from pathlib import Path;p=Path(sys.argv[1]);\ntry:p.rename(p.with_name('STOLEN'));sys.exit(1)\nexcept PermissionError:sys.exit(0)"
                result=subprocess.run(['/usr/bin/python3.12','-I','-S','-B','-c',code,str(stage)],user=self.uid,group=self.gid,extra_groups=[],cwd='/',env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=5);self.assertEqual(result.returncode,0)
        result=self.adopt(hook=hook);self.assertTrue(Path(result['actor_specification_path']).is_file())
    def test_root_symlink_swap_never_changes_synthetic_victim(self):
        import secure_directories as sd
        parent=self.root/'root-safe';parent.mkdir(mode=0o700);victim=self.root/'root-victim';victim.write_text('SYNTHETIC');victim.chmod(0o600);before=victim.stat();target=parent/'new';mkdir=os.mkdir
        def swap(name,*args,**kwargs):
            value=mkdir(name,*args,**kwargs)
            if name=='new':target.rename(parent/'retained');target.symlink_to(victim)
            return value
        with patch.object(os,'mkdir',side_effect=swap):
            with self.assertRaises((w.Stop,OSError)):sd.ensure(target,self.uid,self.gid)
        after=victim.stat();self.assertEqual((before.st_uid,before.st_gid,before.st_mode,before.st_ino),(after.st_uid,after.st_gid,after.st_mode,after.st_ino))
    def test_actor_owned_root_parent_rejected_before_creation(self):
        import secure_directories as sd
        parent=self.root/'actor-parent';parent.mkdir(mode=0o700);os.chown(parent,self.uid,self.gid)
        with self.assertRaises(w.Stop):sd.ensure(parent/'new',self.uid,self.gid)
        self.assertEqual(list(parent.iterdir()),[])
    def test_root_adoption_rejects_uploader_substitution_before_handoff(self):
        value=json.loads(self.source.read_bytes());value['uploader_key_name']='sysethic-production-uploader-SUBSTITUTED';self.source.write_text(json.dumps(value));self.source.chmod(0o600);self.sha=self.authority_sha()
        with self.assertRaisesRegex(w.Stop,'uploader_authority_changed'):self.adopt()
        self.assertFalse((w.INBOX_ROOT/self.op).exists());self.assertFalse((self.source.parent/'actor-handoff').exists())
    def test_symlink_and_lexical_traversal_or_unauthorized_root(self):
        for source in [str(self.root/'unapproved.json'),str(w.SPEC_ROOT/self.op/'..'/self.op/'operation.json')]:
            with self.assertRaises(w.Stop):a.handoff_to_actor(source,self.sha,self.op,start_bound=self.start,expected_artifacts=self.expected,approved_uploader=self.approved_uploader,context_check=lambda:True)
        target=w.INBOX_ROOT/self.op;target.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(FileExistsError):self.adopt()
    def test_uid_gid_transition_failure_is_not_success(self):
        with patch.object(a.os,'fchown',side_effect=PermissionError('injected transition failure')):
            with self.assertRaises(PermissionError):self.adopt()
        self.assertEqual(self.authority_sha(),self.sha)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--run-isolated-privilege-tests',action='store_true');args=parser.parse_args()
    if not args.run_isolated_privilege_tests or os.geteuid()!=0 or os.getegid()!=0:
        print(json.dumps({'privileged_gate':'UNVERIFIED','reason':'explicit flag and actual root UID/GID required','production_operations':0}));raise SystemExit(2)
    os.environ.clear();os.environ.update(PATH='/usr/bin:/bin',LANG='C.UTF-8',HOME='/nonexistent',PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
    scratch=tempfile.TemporaryDirectory(prefix='sysethic-privtest-cwd-');os.chmod(scratch.name,0o700);os.chdir(scratch.name)
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(PrivilegedAdoptionTests);result=unittest.TextTestRunner(verbosity=2).run(suite)
    os.chdir('/');scratch.cleanup()
    print(json.dumps({'privileged_gate':'PASS' if result.wasSuccessful() else 'FAIL','tests_run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'actual_uid_gid_transitions':result.wasSuccessful(),'production_operations':0}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
