"""Disposable adversarial fixtures only. No service start or production paths.

Non-root primitive tests model authority with the current UID; actual root/actor
transitions are separately exercised by privileged_adoption_probe.py.
"""
import copy,datetime as dt,json,os,stat,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'components'),str(Path(__file__).parent)]
import secure_directories as sd
import privileged_dispatcher as d
import privileged_adoption as a
import workflow_common as w
import test_integration as integration

class DirectorySafetyTests(unittest.TestCase):
    def setUp(self):
        scratch=tempfile.TemporaryDirectory(prefix='sysethic-v3-races-');self.addCleanup(scratch.cleanup);self.root=Path(scratch.name);self.root.chmod(0o700)
        self.enterContext(patch.object(sd,'AUTH_UID',os.geteuid()));self.enterContext(patch.object(sd,'AUTH_GID',os.getegid()))
    def test_original_symlink_swap_never_modifies_victim(self):
        victim=self.root/'victim';victim.write_text('SYNTHETIC');victim.chmod(0o600);before=victim.stat();target=self.root/'new';mkdir=os.mkdir
        def swapped(name,*args,**kw):
            result=mkdir(name,*args,**kw)
            if name=='new':target.rename(self.root/'retained');target.symlink_to(victim)
            return result
        with patch.object(sd.os,'mkdir',side_effect=swapped):
            with self.assertRaises((w.Stop,OSError)):d._owned_root(target,os.geteuid(),os.getegid())
        after=victim.stat();self.assertEqual((before.st_uid,before.st_gid,before.st_mode,before.st_ino),(after.st_uid,after.st_gid,after.st_mode,after.st_ino));self.assertEqual(victim.read_text(),'SYNTHETIC')
    def test_directory_substitution_between_creation_and_open(self):
        parent=sd.open_directory(self.root);replacement=self.root/'prepared';replacement.mkdir(mode=0o755);replacement.chmod(0o755);before=replacement.stat()
        def swap(stage):
            if stage=='created_before_open':(self.root/'new').rename(self.root/'retained');replacement.rename(self.root/'new')
        try:
            with self.assertRaises(w.Stop):sd.create(parent,'new',os.geteuid(),os.getegid(),hook=swap)
        finally:os.close(parent)
        after=(self.root/'new').stat();self.assertEqual((before.st_ino,before.st_mode,before.st_uid,before.st_gid),(after.st_ino,after.st_mode,after.st_uid,after.st_gid));self.assertEqual(list((self.root/'new').iterdir()),[])
    def test_directory_substitution_after_open_before_metadata(self):
        parent=sd.open_directory(self.root)
        def swap(stage):
            if stage=='opened_before_metadata':(self.root/'new').rename(self.root/'retained');(self.root/'new').mkdir(mode=0o755);(self.root/'new').chmod(0o755)
        try:
            with self.assertRaises(w.Stop):sd.create(parent,'new',os.geteuid(),os.getegid(),hook=swap)
        finally:os.close(parent)
        self.assertEqual(stat.S_IMODE((self.root/'new').stat().st_mode),0o755)
    def test_untrusted_parent_rejected_before_mkdir(self):
        self.root.chmod(0o770)
        with self.assertRaises(w.Stop):d._owned_root(self.root/'new',os.geteuid(),os.getegid())
        self.assertFalse((self.root/'new').exists());self.root.chmod(0o700)
    def test_existing_directory_is_not_repaired(self):
        target=self.root/'occupied';target.mkdir(mode=0o755);target.chmod(0o755)
        with self.assertRaises(w.Stop):d._owned_root(target,os.geteuid(),os.getegid())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o755)
    def test_symlink_parent_and_lexical_alias_rejected(self):
        alias=self.root/'alias';alias.symlink_to(self.root,target_is_directory=True)
        for target in [str(alias/'new'),str(self.root)+'/../new','//tmp']:
            with self.assertRaises((w.Stop,OSError)):sd.open_directory(target)
    def test_mount_transition_rejected_including_same_device(self):
        with patch.object(sd,'mount_id',side_effect=lambda fd:str(fd)):
            with self.assertRaises(w.Stop):sd.open_directory(self.root)
    def test_metadata_writes_are_descriptor_only(self):
        with patch.object(os,'chown',side_effect=AssertionError('pathname chown forbidden')),patch.object(os,'chmod',side_effect=AssertionError('pathname chmod forbidden')):
            d._owned_root(self.root/'new',os.geteuid(),os.getegid())
        self.assertEqual(stat.S_IMODE((self.root/'new').stat().st_mode),0o700)
    def test_noreplace_never_replaces_occupied_destination(self):
        (self.root/'one').mkdir();(self.root/'two').mkdir();fd=sd.open_directory(self.root)
        try:
            before=(self.root/'two').stat().st_ino
            with self.assertRaises(FileExistsError):sd.rename_noreplace(fd,'one',fd,'two')
            self.assertEqual((self.root/'two').stat().st_ino,before)
        finally:os.close(fd)
    def test_fsync_failure_cannot_report_creation_success(self):
        fd=sd.open_directory(self.root)
        try:
            with patch.object(os,'fsync',side_effect=OSError('synthetic durability failure')):
                with self.assertRaises(OSError):sd.create(fd,'new',os.geteuid(),os.getegid())
        finally:os.close(fd)

class AuthorityAndLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.case=integration.IntegrationTests();self.case.setUp();self.addCleanup(self.case.doCleanups)
    def specification(self):
        c=self.case;pub=c.produce();gen=c.generate(pub);return pub,gen,json.loads(Path(gen['specification_path']).read_text())
    def test_uploader_name_substitution_rejected(self):self.substitute('uploader_key_name','sysethic-production-uploader-OTHER')
    def test_uploader_key_fingerprint_substitution_rejected(self):self.substitute('uploader_key_id_sha256','1'*64)
    def test_uploader_expiration_substitution_rejected(self):self.substitute('uploader_expiration_utc',(w.now()+dt.timedelta(days=2)).isoformat())
    def substitute(self,key,value):
        pub,gen,spec=self.specification();c=self.case;spec[key]=value
        with self.assertRaisesRegex(w.Stop,'uploader_authority_changed'):a.validate_specification(json.dumps(spec).encode(),c.op,start_bound=w.read_json(pub['receipt_path'])['backup_started_at_utc'],expected_artifacts=c.expected(pub),approved_uploader=c.approved_uploader)
    def test_approved_uploader_and_unchanged_v3_schema_pass(self):
        pub,gen,spec=self.specification();self.assertEqual(self.case.checked(gen,pub),spec)
    def test_root_rechecks_uploader_after_actor_rehashes_substitution(self):
        c=self.case;auth=c.auth();start=w.now().isoformat();backend=integration.FakeBackend(c,start);protocol=d.Protocol(backend)
        with patch.object(d,'OFFHOST_ROOT',c.sealed):result=d.actor_work(auth,start,lambda method,args:protocol.handle({'method':method,'args':args}),backend.boot_id,integration.base.o)
        path=Path(result['generated']['specification_path']);spec=w.parse(path.read_bytes());spec['uploader_key_id_sha256']='2'*64;path.write_text(json.dumps(spec));result['generated']['specification_sha256']=a.hashlib_file(path)
        with self.assertRaisesRegex(w.Stop,'uploader_authority_changed'):d._bind_actor_result(result,backend,start,approved_uploader=a.uploader_authority(auth))
    def test_authenticated_oneshot_order_passes(self):
        c=self.case;rows,start,end=c.valid_journal();self.assertEqual(c.correlate(rows,start,end)['invocation_id'],'c'*32)
    def test_simple_order_rejected_under_explicit_oneshot_policy(self):
        c=self.case;rows,start,end=c.valid_journal();rows[-1]['__REALTIME_TIMESTAMP']=str(int(rows[0]['__REALTIME_TIMESTAMP'])+1);rows[-1]['__MONOTONIC_TIMESTAMP']=str(int(rows[0]['__MONOTONIC_TIMESTAMP'])+1)
        with self.assertRaisesRegex(w.Stop,'journal_event_order'):c.correlate(rows,start,end)
    def test_failed_interrupted_ambiguous_and_forged_completion_rejected(self):
        c=self.case;rows,start,end=c.valid_journal()
        for state in ['failed','canceled','timeout']:
            bad=copy.deepcopy(rows);bad[-1]['JOB_RESULT']=state
            with self.assertRaises(w.Stop):c.correlate(bad,start,end)
        for bad in [rows[:-1],rows+[rows[-1]],rows[:-1]+[dict(rows[1],JOB_RESULT='done',MESSAGE_ID='39f53479d3a045ac8e11786248231fbf')]]:
            with self.assertRaises(w.Stop):c.correlate(bad,start,end)
    def test_common_service_policy_pins_oneshot_hardening_and_timeout(self):
        policy=set(d.unit_policy());self.assertTrue({'Type=oneshot','Restart=no','TimeoutStartSec=180','TimeoutStopSec=10','KillMode=control-group','NoNewPrivileges=yes','CapabilityBoundingSet=','AmbientCapabilities=','PrivateDevices=yes','ProtectKernelTunables=yes','ProtectKernelModules=yes','ProtectControlGroups=yes','PrivateNetwork=yes','RestrictAddressFamilies=AF_UNIX'}<=policy);self.assertFalse(any(x.startswith('RuntimeMaxSec=') for x in policy))

if __name__=='__main__':unittest.main()
