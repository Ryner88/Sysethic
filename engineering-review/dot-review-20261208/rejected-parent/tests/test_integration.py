"""Integration policy/RPC tests. No host root, real systemd jobs, credentials or B2."""
import copy,datetime as dt,hashlib,importlib.util,json,os,socket,stat,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'components'),str(Path(__file__).parent)]
import test_workflow as base
import workflow_common as w
import privileged_adoption as a
import privileged_dispatcher as d

class FakeBackend:
    def __init__(self,test,start):self.test=test;self.start=start;self.op=test.op;self.boot_id=test.adapter.journal_boot_id;self.calls=[]
    def binding(self):self.calls.append('binding');return self.test.actor()
    def recipient(self):return w.RECIPIENT_PATH.read_text().strip()
    def helper_pins(self):return self.test.helper()
    def capture(self,path,unit,start):
        w.require(path==str(w.SNAPSHOTS/('.qualification-'+self.test.op)/'capture') and unit==w.CAPTURE_UNIT and start==self.start,'fake_capture_binding');self.calls.append('capture');return self.test.adapter.capture(Path(path),unit,start)
    def journal(self,*args):
        self.calls.append('journal');rows=self.test.adapter.journal(*args);self.bundle=w.SNAPSHOTS/('.qualification-'+self.op)/'capture'/self.test.adapter.identity;self.correlated=w.correlate(rows,*args,self.bundle.name,w.PRODUCTION['commit'],boot_id=self.boot_id);return rows
    def verify(self,path):
        self.calls.append('verify');result=self.test.adapter.verify(Path(path));self.verified_artifacts={p.name:a.hashlib_file(p) for p in Path(path).iterdir()};self.local_verified_at=w.now().isoformat();return result

class IntegrationTests(unittest.TestCase):
    setUp=base.WorkflowTests.setUp
    produce=base.WorkflowTests.produce
    request=base.WorkflowTests.request
    generate=base.WorkflowTests.generate
    transport_generated=base.WorkflowTests.transport_generated
    def auth(self):
        current=w.now();return {'format':'sysethic-coordinated-authorization-v2','operation_id':self.op,'scope':'one-capture-local-qualification-and-specification-only','authorized_at_utc':current.isoformat(),'expires_at_utc':(current+dt.timedelta(seconds=60)).isoformat(),'uploader_key_name':'sysethic-production-uploader-SYNTHETIC','uploader_key_id_sha256':w.digest(b'SYNTHETIC_ID'),'uploader_expiration_utc':(current+dt.timedelta(hours=24)).isoformat(),'service_invocation_id':'f'*32,'source_binding_verified_at_utc':current.isoformat()}
    def expected(self,pub):
        return {p.name:a.hashlib_file(p) for p in Path(pub['bundle_path']).iterdir() if p.name!='snapshot-qualification.json'}
    def checked(self,gen,pub,**kwargs):
        receipt=w.read_json(pub['receipt_path']);return a.validate_specification(Path(gen['specification_path']).read_bytes(),self.op,start_bound=receipt['backup_started_at_utc'],expected_artifacts=self.expected(pub),approved_uploader=self.approved_uploader,**kwargs)
    def test_full_synthetic_rpc_capture_qualification_binding_adoption_policy_and_fake_transport(self):
        auth=self.auth();start=w.now().isoformat();backend=FakeBackend(self,start);protocol=d.Protocol(backend)
        def call(method,args):return protocol.handle({'method':method,'args':args})
        with patch.object(d,'OFFHOST_ROOT',self.sealed):result=d.actor_work(auth,start,call,backend.boot_id,base.o)
        d._bind_actor_result(result,backend,start,approved_uploader=a.uploader_authority(auth))
        pub=result['publication'];gen=result['generated'];self.approved_uploader=a.uploader_authority(auth);spec=self.checked(gen,pub);self.assertEqual(spec['backup_started_at_utc'],start);self.assertEqual(protocol.phase,'VERIFIED');self.assertEqual(backend.calls.count('capture'),1)
        # Explicit rehearsal-only handoff uses current UID, never disables the
        # production root gate. Kernel privilege proof remains UNVERIFIED.
        simulated=self.root/'SIMULATED-ADOPTION';simulated.mkdir(mode=0o700);fd=a._directory(simulated,os.geteuid(),os.getegid())
        try:
            raw=Path(gen['specification_path']).read_bytes();a._write(fd,'operation.json',raw,os.geteuid(),os.getegid());copied,_=a._read(fd,'operation.json',os.geteuid(),os.getegid());self.assertEqual(w.digest(copied),gen['specification_sha256'])
        finally:os.close(fd)
        outcome=self.transport_generated({'specification':spec});self.assertEqual(outcome['status'],'UPLOAD_READBACK_VERIFIED');self.assertEqual(len(self.transport.objects),2)
    def test_dispatch_has_no_implicit_nonroot_entry(self):
        with patch.object(d.subprocess,'run',side_effect=AssertionError('OS command forbidden')):
            with self.assertRaises(w.Stop):d.dispatch('/missing','0'*64)
    def test_authorization_unknown_fields_scope_expiry_and_operation(self):
        good=self.auth();self.assertEqual(d.authorization(good),good)
        for bad in [dict(good,extra=1),dict(good,scope='transport'),dict(good,operation_id='../x'),dict(good,expires_at_utc='2000-01-01T00:00:00Z'),dict(good,expires_at_utc=(w.now()+dt.timedelta(hours=1)).isoformat())]:
            with self.assertRaises(w.Stop):d.authorization(bad)
    def test_rpc_unknown_method_cannot_execute_transport_or_shell(self):
        protocol=d.Protocol(FakeBackend(self,w.now().isoformat()))
        for method in ['TRANSPORT','SHELL','EXEC','RETRY','RESTORE']:
            with self.assertRaises(w.Stop):protocol.handle({'method':method,'args':[]})
    def test_rpc_order_duplicate_capture_and_failure_stays_pending(self):
        backend=FakeBackend(self,w.now().isoformat());protocol=d.Protocol(backend)
        with self.assertRaises(w.Stop):protocol.handle({'method':'VERIFY','args':['/tmp/no']})
        protocol.handle({'method':'PREFLIGHT','args':[]})
        with patch.object(backend,'capture',side_effect=w.Stop('failed_backup_service')):
            with self.assertRaises(w.Stop):protocol.handle({'method':'CAPTURE','args':['wrong',w.CAPTURE_UNIT,backend.start]})
        self.assertEqual(protocol.phase,'CAPTURE_PENDING')
        with self.assertRaises(w.Stop):protocol.handle({'method':'CAPTURE','args':['wrong',w.CAPTURE_UNIT,backend.start]})
        with self.assertRaises(w.Stop):protocol.handle({'method':'VERIFY','args':['wrong']})
    def test_rpc_request_count_is_bounded(self):
        protocol=d.Protocol(FakeBackend(self,w.now().isoformat()))
        for _ in range(d.RPC_LIMIT):protocol.handle({'method':'HELPERS','args':[]})
        with self.assertRaises(w.Stop):protocol.handle({'method':'HELPERS','args':[]})
    def valid_journal(self):
        self.adapter.capture(self.root/'journal-capture',w.CAPTURE_UNIT,w.now().isoformat())
        start=(self.adapter.begin-dt.timedelta(seconds=1)).isoformat();end=(self.adapter.end+dt.timedelta(seconds=1)).isoformat()
        rows=self.adapter.journal(w.CAPTURE_UNIT,start,end);return rows,start,end
    def correlate(self,rows,start,end):return w.correlate(rows,w.CAPTURE_UNIT,start,end,self.adapter.identity,w.PRODUCTION['commit'],boot_id=self.adapter.journal_boot_id)
    def test_manager_and_worker_authentication_positive(self):
        rows,start,end=self.valid_journal();result=self.correlate(rows,start,end);self.assertEqual(result['invocation_id'],'c'*32)
    def test_worker_impersonation_of_done_is_rejected(self):
        rows,start,end=self.valid_journal();worker=copy.deepcopy(rows[1]);worker['JOB_RESULT']='done';worker['MESSAGE_ID']='39f53479d3a045ac8e11786248231fbf';worker.pop('MESSAGE');rows[-1]=worker
        with self.assertRaises(w.Stop):self.correlate(rows,start,end)
    def test_manager_origin_uid_gid_pid_boot_exe_and_transport_required(self):
        rows,start,end=self.valid_journal()
        for key,value in [('_UID','996'),('_GID','987'),('_PID','123'),('_BOOT_ID','f'*32),('_EXE','/tmp/forged'),('_TRANSPORT','stdout'),('_SYSTEMD_UNIT',w.CAPTURE_UNIT)]:
            bad=copy.deepcopy(rows);bad[-1][key]=value
            with self.assertRaises(w.Stop):self.correlate(bad,start,end)
    def test_missing_trusted_manager_field_fails_closed(self):
        rows,start,end=self.valid_journal()
        for key in ['_UID','_PID','_BOOT_ID','__MONOTONIC_TIMESTAMP','_EXE']:
            bad=copy.deepcopy(rows);bad[-1].pop(key)
            with self.assertRaises(w.Stop):self.correlate(bad,start,end)
    def test_failed_or_conflicting_manager_completion_is_rejected(self):
        rows,start,end=self.valid_journal()
        for field,value in [('JOB_RESULT','failed'),('UNIT_RESULT','exit-code'),('RESULT','timeout')]:
            bad=copy.deepcopy(rows);bad[-1][field]=value
            with self.assertRaises(w.Stop):self.correlate(bad,start,end)
        bad=copy.deepcopy(rows);conflict=copy.deepcopy(rows[-1]);conflict['JOB_RESULT']='failed';bad.append(conflict)
        with self.assertRaises(w.Stop):self.correlate(bad,start,end)
    def test_missing_or_duplicate_success_completion_is_rejected(self):
        rows,start,end=self.valid_journal()
        for bad in [rows[:-1],rows[:2]+rows[3:],rows+[rows[-1]]]:
            with self.assertRaises(w.Stop):self.correlate(bad,start,end)
    def test_full_adoption_semantics_reject_fixed_policy_substitution(self):
        pub=self.produce();gen=self.generate(pub);good=json.loads(Path(gen['specification_path']).read_text());start=w.read_json(pub['receipt_path'])['backup_started_at_utc']
        for key,value in [('bucket_id','wrong'),('destination_prefix','other/'),('recipient','wrong'),('recipient_sha256','0'*64),('offhost_helper_sha256','0'*64),('recovery_helper_sha256','0'*64),('production_database_inode',1),('deployment_commit','0'*40),('attempt_directory',str(self.root/'other')),('upload_start_max_age_seconds',901),('readback_max_age_seconds',3601)]:
            bad=dict(good);bad[key]=value
            with self.assertRaises((w.Stop,a.semantics.Stop)) as result:a.validate_specification(json.dumps(bad).encode(),self.op,start_bound=start,expected_artifacts=self.expected(pub),approved_uploader=self.approved_uploader)
            self.assertIsInstance(result.exception,(w.Stop,a.semantics.Stop))
    def test_changed_start_bound_or_operation_is_rejected(self):
        pub=self.produce();gen=self.generate(pub);raw=Path(gen['specification_path']).read_bytes()
        with self.assertRaises(w.Stop):a.validate_specification(raw,'b'*32,start_bound=w.now().isoformat(),expected_artifacts=self.expected(pub),approved_uploader=self.approved_uploader)
        with self.assertRaises(w.Stop):a.validate_specification(raw,self.op,start_bound=w.now().isoformat(),expected_artifacts=self.expected(pub),approved_uploader=self.approved_uploader)
    def test_changed_verified_hash_binding_rejected(self):
        pub=self.produce();gen=self.generate(pub);expected=self.expected(pub);expected['database.sqlite3']='0'*64
        with self.assertRaises(w.Stop):a.validate_specification(Path(gen['specification_path']).read_bytes(),self.op,start_bound=w.read_json(pub['receipt_path'])['backup_started_at_utc'],expected_artifacts=expected,approved_uploader=self.approved_uploader)
    def test_occupied_attempt_blocks_adoption(self):
        pub=self.produce();gen=self.generate(pub);(w.ATTEMPTS/('fresh-transport-'+self.op)).mkdir(mode=0o700)
        with self.assertRaises(w.Stop):self.checked(gen,pub)
    def test_canonical_path_policy_rejects_parent_dot_double_slash_and_symlink(self):
        (self.root/'inside').mkdir(mode=0o700)
        for value in [str(self.root/'inside'/'..'/'outside'),str(self.root)+'/./bad',str(self.root)+'//bad']:
            with self.assertRaises(w.Stop):w.no_links(value)
        (self.root/'alias').symlink_to(self.root/'inside',target_is_directory=True)
        with self.assertRaises(w.Stop):w.no_links(self.root/'alias'/'new')
    def test_descriptor_copy_is_exclusive_and_checks_owner_group_mode_hash(self):
        directory=self.root/'fd-copy';directory.mkdir(mode=0o700);fd=a._directory(directory,os.geteuid(),os.getegid())
        try:
            a._write(fd,'operation.json',b'{}\n',os.geteuid(),os.getegid());data,_=a._read(fd,'operation.json',os.geteuid(),os.getegid());self.assertEqual(data,b'{}\n')
            with self.assertRaises(FileExistsError):a._write(fd,'operation.json',b'overwrite',os.geteuid(),os.getegid())
            with self.assertRaises(w.Stop):a._read(fd,'operation.json',os.geteuid()+1,os.getegid())
            with self.assertRaises(w.Stop):a._read(fd,'operation.json',os.geteuid(),os.getegid()+1)
            (directory/'operation.json').chmod(0o644)
            with self.assertRaises(w.Stop):a._read(fd,'operation.json',os.geteuid(),os.getegid())
        finally:os.close(fd)
    def test_directory_substitution_is_detected_after_open(self):
        path=self.root/'original-dir';path.mkdir(mode=0o700);fd=a._directory(path,os.geteuid(),os.getegid());path.rename(self.root/'moved-dir');path.mkdir(mode=0o700)
        try:
            with self.assertRaises(w.Stop):a._same_path(path,fd,os.geteuid(),os.getegid())
        finally:os.close(fd)
    def test_uid_transition_failure_cannot_report_adoption_success(self):
        directory=self.root/'failed-owner';directory.mkdir(mode=0o700);fd=a._directory(directory,os.geteuid(),os.getegid())
        try:
            with patch.object(a.os,'fchown',side_effect=PermissionError('synthetic denied')):
                with self.assertRaises(PermissionError):a._write(fd,'operation.json',b'{}',os.geteuid(),os.getegid())
        finally:os.close(fd)
    def test_socket_eof_and_malformed_frames_fail_closed(self):
        left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            d._send(left,{'ok':True,'result':'synthetic'});self.assertEqual(d._recv(right)['result'],'synthetic')
            left.close()
            with self.assertRaises(w.Stop):d._recv(right)
        finally:left.close();right.close()
    def test_capture_command_is_fixed_and_publication_goes_to_journal(self):
        auth=self.auth();start=w.now().isoformat();backend=d.ProductionBackend(auth,start)
        backend.capture_root.mkdir(parents=True,mode=0o700);calls=[]
        with patch.object(backend,'root'),patch.object(backend,'binding',return_value=dict(w.PRODUCTION)),patch.object(d,'_capture_program',return_value='TRUSTED_SYNTHETIC_PROGRAM '+d.RECOVERY),patch.object(d,'_run',side_effect=lambda args,timeout:calls.append(args) or ''):
            backend.capture(str(backend.capture_root),w.CAPTURE_UNIT,start)
        self.assertEqual(len(calls),1);self.assertNotIn('--pipe',calls[0]);self.assertIn('StandardOutput=journal',calls[0]);self.assertIn(d.PYTHON,calls[0]);self.assertIn(d.RECOVERY,calls[0][calls[0].index('-c')+1]);self.assertIn('--unit='+w.CAPTURE_UNIT,calls[0])
    def test_root_collector_rejects_worker_manager_impersonation_independently(self):
        auth=self.auth();start=w.now().isoformat();backend=d.ProductionBackend(auth,start);backend.boot_id=self.adapter.journal_boot_id
        backend.capture_root.mkdir(parents=True,mode=0o700);self.adapter.capture(backend.capture_root,w.CAPTURE_UNIT,start);end=w.now().isoformat();backend.capture_window_end=end
        rows=self.adapter.journal(w.CAPTURE_UNIT,start,end);rows[-1]=dict(rows[1],JOB_RESULT='done',MESSAGE_ID='39f53479d3a045ac8e11786248231fbf');raw='\n'.join(json.dumps(row) for row in rows)
        with patch.object(backend,'root'),patch.object(d,'_run',return_value=raw):
            with self.assertRaises(w.Stop):backend.journal(w.CAPTURE_UNIT,start,end)
        self.assertFalse(hasattr(backend,'correlated'))
    def test_command_timeout_and_output_limit_are_bounded(self):
        with self.assertRaises(w.Stop):d._run(['/usr/bin/python3','-B','-c','import time; time.sleep(1)'],.03)
        with patch.object(d,'MAX_FRAME',1024):
            with self.assertRaises(w.Stop):d._run(['/usr/bin/python3','-B','-c','print("x"*4096)'],2)
    def test_command_dispatch_uses_no_shell(self):
        self.assertEqual(d._run(['/usr/bin/python3','-B','-c','print("synthetic")'],2),'synthetic')

    def test_root_rejects_actor_result_substitution_before_adoption(self):
        auth=self.auth();start=w.now().isoformat();backend=FakeBackend(self,start);protocol=d.Protocol(backend)
        with patch.object(d,'OFFHOST_ROOT',self.sealed):result=d.actor_work(auth,start,lambda method,args:protocol.handle({'method':method,'args':args}),backend.boot_id,base.o)
        self.assertEqual(d._bind_actor_result(result,backend,start,approved_uploader=a.uploader_authority(auth)),result)
        for modify in ['operation','hash','destination','unknown']:
            bad=copy.deepcopy(result)
            if modify=='operation':bad['publication']['operation_id']='b'*32
            elif modify=='hash':bad['publication']['receipt_sha256']='0'*64
            elif modify=='destination':bad['generated']['specification_path']=str(self.root/'unapproved.json')
            else:bad['publication']['unknown']='not-accepted'
            with self.assertRaises(w.Stop):d._bind_actor_result(bad,backend,start,approved_uploader=a.uploader_authority(auth))

    def test_unknown_pending_snapshot_workspaces_block_new_dispatch(self):
        self.assertTrue(d.pending_workspace_check(self.output,w.DISPATCH_ROOT))
        (self.output/'.pending-unknown').mkdir(mode=0o700)
        with self.assertRaises(w.Stop):d.pending_workspace_check(self.output,w.DISPATCH_ROOT)
    def test_orphaned_qualification_workspace_requires_durable_root_completion(self):
        operation='b'*32;(self.output/('.qualification-'+operation)).mkdir(mode=0o700)
        with self.assertRaises(w.Stop):d.pending_workspace_check(self.output,w.DISPATCH_ROOT)
        guard=w.DISPATCH_ROOT/operation;guard.mkdir(mode=0o700);w.publish_json(guard/'complete.json',{'operation_id':operation,'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','transport_execution_authorized':False})
        self.assertTrue(d.pending_workspace_check(self.output,w.DISPATCH_ROOT))

    def test_controller_rejects_secret_bearing_environment_without_logging_it(self):
        with patch.dict(os.environ,{'SYNTHETIC_UNAPPROVED_VARIABLE':'do-not-log'}):
            with self.assertRaisesRegex(w.Stop,'clean_root_environment_required'):d.clean_controller_environment()
    def test_controller_accepts_only_minimal_clean_environment(self):
        with patch.dict(os.environ,{'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8'},clear=True):self.assertTrue(d.clean_controller_environment())

    def test_failed_local_verify_cannot_be_repeated_or_completed(self):
        backend=FakeBackend(self,w.now().isoformat());protocol=d.Protocol(backend);protocol.phase='JOURNALED'
        with patch.object(backend,'verify',side_effect=w.Stop('failed_local_verification')):
            with self.assertRaises(w.Stop):protocol.handle({'method':'VERIFY','args':['synthetic']})
        self.assertEqual(protocol.phase,'VERIFY_PENDING')
        with self.assertRaises(w.Stop):protocol.handle({'method':'VERIFY','args':['synthetic']})
    def test_failed_journal_handoff_cannot_advance_or_retry(self):
        backend=FakeBackend(self,w.now().isoformat());protocol=d.Protocol(backend);protocol.phase='CAPTURED'
        with patch.object(backend,'journal',side_effect=w.Stop('missing_manager_evidence')):
            with self.assertRaises(w.Stop):protocol.handle({'method':'JOURNAL','args':[w.CAPTURE_UNIT,backend.start,backend.start]})
        self.assertEqual(protocol.phase,'JOURNAL_PENDING')
        with self.assertRaises(w.Stop):protocol.handle({'method':'VERIFY','args':['synthetic']})

    def test_real_adoption_denial_stops_the_synthetic_phase_chain(self):
        def chain():
            pub=self.produce();gen=self.generate(pub);start=w.read_json(pub['receipt_path'])['backup_started_at_utc']
            a.seal_actor_specification(gen['specification_path'],gen['specification_sha256'],self.op,start_bound=start,expected_artifacts=self.expected(pub),approved_uploader=self.approved_uploader,context_check=lambda:True)
            self.transport_generated(gen)
        with patch.object(self.transport,'upload',side_effect=AssertionError('no downstream transport')) as remote:
            with self.assertRaises(w.Stop):chain()
            remote.assert_not_called()

    def test_no_new_privileges_is_verified_in_a_disposable_child(self):
        pid=os.fork()
        if pid==0:
            try:d._no_new_privileges();os._exit(0)
            except BaseException:os._exit(1)
        status=d._reap(pid);self.assertTrue(os.WIFEXITED(status));self.assertEqual(os.WEXITSTATUS(status),0)

    def test_semantic_validator_functions_match_approved_v3_AST(self):
        import ast
        original=ast.parse((base.ROOT/'original/v3_transport.py').read_text());derived=ast.parse((base.ROOT/'components/v3_semantics.py').read_text())
        funcs=lambda tree:{n.name:ast.dump(n,include_attributes=False) for n in tree.body if isinstance(n,ast.FunctionDef)}
        before,after=funcs(original),funcs(derived)
        for name in ['validate_spec','validate_bundle','freshness','parse']:self.assertEqual(before[name],after[name])

if __name__=='__main__':unittest.main()
