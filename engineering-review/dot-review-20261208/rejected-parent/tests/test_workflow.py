"""Temporary SQLite/API fixtures only; socket connects denied; fake B2 only."""
import contextlib,copy,datetime as dt,hashlib,importlib.util,io,json,os,socket,sys,threading,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'components'),str(Path(__file__).resolve().parent/'fixtures')]
import workflow_common as w
import qualification_producer as q
import specification_generator as g
import privileged_adoption as adoption
import v3_semantics as semantics
from tests import test_offhost_recovery as f
o=f.offhost
s=importlib.util.spec_from_file_location('frozen_v3',ROOT/'original/v3_transport.py');v=importlib.util.module_from_spec(s);s.loader.exec_module(v)

class Adapter:
    helper_sha256=w.CONTRACT['RECOVERY_SHA']
    journal_boot_id='e'*32
    def __init__(self,test):self.test=test;self.calls=0;self.mode=None
    def capture(self,root,unit,start):
        self.calls+=1;self.begin=w.now()
        with contextlib.redirect_stdout(io.StringIO()):o.recovery.backup(self.test.db,self.test.repo,root,sys.executable)
        candidates=list(root.iterdir());self.identity=candidates[0].name;self.public=w.now();self.end=w.now()
        if self.mode=='multiple':(root/'20990101T000000Z-aaaaaaaa').mkdir(mode=0o700)
    def journal(self,unit,start,end):
        def row(t,manager=False,**extra):
            base={'__REALTIME_TIMESTAMP':str(int(t.timestamp()*1000000)),'__MONOTONIC_TIMESTAMP':str(int(t.timestamp()*1000000)),'_BOOT_ID':self.journal_boot_id}
            if manager:base.update(_PID='1',_UID='0',_GID='0',_COMM='systemd',_EXE='/usr/lib/systemd/systemd',_SYSTEMD_UNIT='init.scope',_TRANSPORT='journal')
            else:base.update(_PID='12345',_UID=str(w.WORKER_UID),_GID=str(w.WORKER_GID),_SYSTEMD_UNIT=unit,_TRANSPORT='stdout')
            return dict(base,**extra)
        inv='c'*32;commit=w.PRODUCTION['commit']
        rows=[row(self.begin,manager=True,UNIT=unit,INVOCATION_ID=inv,MESSAGE_ID='7d4958e842da4a758f6c1cdc7b36dcc5'),row(self.public,_SYSTEMD_INVOCATION_ID=inv,MESSAGE=json.dumps({'published':self.identity,'commit':commit,'integrity':'ok','application_health':'not_tested'})),row(self.end,manager=True,UNIT=unit,INVOCATION_ID=inv,MESSAGE_ID='7ad2d189f7e94e70a38c781354912448'),row(self.end,manager=True,UNIT=unit,INVOCATION_ID=inv,MESSAGE_ID='39f53479d3a045ac8e11786248231fbf',JOB_RESULT='done')]
        if self.mode=='missing':return []
        if self.mode=='ambiguous':rows[2]['INVOCATION_ID']='d'*32
        if self.mode=='delayed':rows[1]['__REALTIME_TIMESTAMP']=str(int((w.timestamp(end)+dt.timedelta(seconds=1)).timestamp()*1000000))
        if self.mode=='duplicate':rows.insert(2,rows[1].copy())
        if self.mode=='no_done':rows.pop()
        return rows
    def verify(self,bundle):return o.recovery.verify(bundle)

class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket.socket,'connect',side_effect=AssertionError('Real network prohibited')))
        f.OffhostTests.setUp(self)
        commit=json.loads((self.bundle/'manifest.json').read_text())['commit']
        self.enterContext(patch.dict(w.PRODUCTION,commit=commit))
        for module,name,value in [(w,'SNAPSHOTS',self.output),(w,'ATTEMPTS',self.root/'attempts'),(w,'RECIPIENT_PATH',self.root/'recipient'),(v,'SNAPSHOTS',self.output),(v,'ATTEMPTS',self.root/'attempts'),(v,'RECIPIENT_PATH',self.root/'recipient'),(v,'COMMIT',commit)]:self.enterContext(patch.object(module,name,value))
        self.enterContext(patch.object(w,'WORKER_UID',os.geteuid()));self.enterContext(patch.object(w,'WORKER_GID',os.getegid()))
        for name in ['DRAFT_ROOT','SPEC_ROOT','INBOX_ROOT','DISPATCH_ROOT','AUTH_ROOT']:
            value=self.root/name.lower();value.mkdir(mode=0o700);self.enterContext(patch.object(w,name,value))
        for name,value in [('SNAPSHOTS',self.output),('ATTEMPTS',w.ATTEMPTS),('RECIPIENT_PATH',w.RECIPIENT_PATH),('COMMIT',commit)]:self.enterContext(patch.object(semantics,name,value))
        w.ATTEMPTS.mkdir(mode=0o700);w.RECIPIENT_PATH.write_text(w.CONTRACT['RECIPIENT']+'\n')
        self.actor=lambda:dict(w.PRODUCTION)
        self.helper=lambda:{'offhost':w.CONTRACT['OFFHOST_SHA'],'recovery':w.CONTRACT['RECOVERY_SHA']}
        self.adapter=Adapter(self);self.op='a'*32;self.original={p.name:o.sha(p) for p in self.bundle.iterdir() if p.is_file()}
        self.transport.bucket=w.CONTRACT['BUCKET'];self.transport.prefix='production/backups/'
        info=self.transport.info;self.enterContext(patch.object(self.transport,'info',side_effect=lambda identity:dict(info(identity),uploadTimestamp=int(w.now().timestamp()*1000))))
    def produce(self,**kwargs):return q.produce({'operation_id':self.op},self.adapter,binding_check=self.actor,preflight=lambda:True,**kwargs)
    def request(self,published):return {'operation_id':self.op,'bundle_path':published['bundle_path'],'producer_receipt_path':published['receipt_path'],'producer_receipt_sha256':published['receipt_sha256'],'uploader_key_name':'sysethic-production-uploader-SYNTHETIC','uploader_key_id_sha256':w.digest(b'SYNTHETIC_ID'),'uploader_expiration_utc':(w.now()+dt.timedelta(hours=24)).isoformat(timespec='milliseconds')}
    def generate(self,published,**kwargs):
        request=self.request(published);self.approved_uploader=adoption.uploader_authority(request)
        return g.generate(request,specification_directory=w.DRAFT_ROOT/self.op,output=self.sealed,offhost=o,binding_check=self.actor,helper_check=self.helper,recipient_check=lambda:w.RECIPIENT_PATH.read_text().strip(),**kwargs)
    def transport_generated(self,generated):return v.transport_package(generated['specification'],o,self.transport,age=str(self.age),output=self.sealed,owners={os.geteuid()},permission_guard=lambda:None)
    def test_complete_synthetic_state_machine_and_unchanged_v3_compatibility(self):
        pub=self.produce();gen=self.generate(pub);self.assertEqual(self.adapter.calls,1)
        self.assertEqual(v.validate_spec(gen['specification']),gen['specification']);v.validate_bundle(gen['specification'],{os.geteuid()})
        result=self.transport_generated(gen);self.assertEqual(result['status'],'UPLOAD_READBACK_VERIFIED');self.assertEqual(len(self.transport.objects),2)
        self.assertEqual({p.name:o.sha(p) for p in self.bundle.iterdir() if p.is_file()},self.original)
    def test_producer_unknown_and_missing_fields(self):
        for req in [{},{'operation_id':self.op,'unknown':True}]:
            with self.assertRaises(w.Stop):q.produce(req,self.adapter,binding_check=self.actor,preflight=lambda:True)
        self.assertEqual(self.adapter.calls,0)
    def test_generator_unknown_missing_and_hash_syntax(self):
        pub=self.produce();req=self.request(pub)
        for bad in [dict(req,unknown=1),{k:x for k,x in req.items() if k!='producer_receipt_sha256'},dict(req,producer_receipt_sha256='bad')]:
            with self.assertRaises(w.Stop):g.generate(bad,specification_directory=self.root/'spec',output=self.sealed,offhost=o,binding_check=self.actor,helper_check=self.helper,recipient_check=lambda:w.RECIPIENT_PATH.read_text().strip())
    def test_modified_database_manifest_release_qualification_or_verification(self):
        pub=self.produce();bundle=Path(pub['bundle_path'])
        for name in ['database.sqlite3','manifest.json','release.tar.gz','snapshot-qualification.json','verification.json']:
            path=bundle/name;old=path.read_bytes();path.write_bytes(old+b'\n')
            try:
                with self.assertRaises((w.Stop,KeyError,ValueError)):self.generate(pub)
            finally:path.write_bytes(old)
    def test_qualification_schema_status_timestamp_and_source_rejection(self):
        pub=self.produce();b=Path(pub['bundle_path']);e=w.read_json(b/'snapshot-qualification.json');m=w.read_json(b/'manifest.json');r=w.read_json(b/'verification.json');h=w.bundle_hashes(b)
        for bad in [dict(e,unknown=1),{k:x for k,x in e.items() if k!='integrity'},dict(e,integrity='PASS'),dict(e,configuration_included=0),dict(e,source_inode=1),dict(e,backup_started_at_utc='bad'),dict(e,artifact_sha256={}),dict(e,schema_sha256='0'*64)]:
            with self.assertRaises(w.Stop):w.check_evidence(bad,m,r,h,b.name,e['backup_started_at_utc'],e['backup_completed_at_utc'])
    def test_changed_source_binding_before_capture(self):
        with self.assertRaises(w.Stop):q.produce({'operation_id':self.op},self.adapter,binding_check=lambda:dict(w.PRODUCTION,inode=1),preflight=lambda:True)
        self.assertEqual(self.adapter.calls,0)
    def journal_case(self,mode):
        self.adapter.mode=mode
        with self.assertRaises(w.Stop):self.produce()
        self.assertFalse([p for p in self.output.iterdir() if p.is_dir() and not p.name.startswith('.') and p!=self.bundle])
        self.assertTrue((self.output/('.qualification-'+self.op)/'failure.json').exists())
    def test_missing_journal(self):self.journal_case('missing')
    def test_delayed_journal(self):self.journal_case('delayed')
    def test_ambiguous_invocation(self):self.journal_case('ambiguous')
    def test_multiple_publication_records(self):self.journal_case('duplicate')
    def test_missing_successful_job_completion(self):self.journal_case('no_done')
    def test_multiple_candidate_bundles(self):self.journal_case('multiple')
    def test_qualification_write_failure_preserves_private_stage(self):
        original=w.publish_json
        def fail(path,value):
            if Path(path).name=='snapshot-qualification.json':raise OSError('synthetic disk failure')
            return original(path,value)
        with patch.object(w,'publish_json',side_effect=fail):
            with self.assertRaises(OSError):self.produce()
        self.assertEqual(self.adapter.calls,1)
        with self.assertRaises(w.Stop):self.produce()
        self.assertEqual(self.adapter.calls,1)
    def crash(self,event):
        def hook(phase):
            if phase==event:raise RuntimeError('injected interruption')
        with self.assertRaises(RuntimeError):self.produce(hook=hook)
        workspace=self.output/('.qualification-'+self.op);self.assertTrue((workspace/'failure.json').exists())
        with self.assertRaises(w.Stop):self.produce()
        self.assertEqual(self.adapter.calls,1)
    def test_crash_before_atomic_publication(self):self.crash('before_final_publication')
    def test_crash_after_atomic_rename(self):self.crash('after_final_rename')
    def test_crash_after_directory_fsync(self):self.crash('after_publication_fsync')
    def test_crash_before_receipt(self):self.crash('before_publication_receipt')
    def test_no_replace_rename_cannot_overwrite_occupied_target(self):
        src=self.root/'rename-source';dst=self.root/'rename-target';src.mkdir(mode=0o700);dst.mkdir(mode=0o700);(dst/'evidence').write_text('preserve')
        with self.assertRaises(w.Stop):w.rename_exclusive(src,dst)
        self.assertEqual((dst/'evidence').read_text(),'preserve');self.assertTrue(src.exists())
    def test_symlink_bundle_and_occupied_specification_or_attempt(self):
        pub=self.produce();attempt=w.ATTEMPTS/('fresh-transport-'+self.op);attempt.mkdir(mode=0o700)
        with self.assertRaises(w.Stop):self.generate(pub)
        # New disposable fixture removal only, never historical/production artifacts.
        attempt.rmdir();(w.DRAFT_ROOT/self.op).mkdir(mode=0o700)
        with self.assertRaises(w.Stop):self.generate(pub)
    def test_pending_journal_blocks_specification_generation(self):
        pub=self.produce();gen=self.generate(pub)
        def uncertain(path,name):raise RuntimeError('ack lost')
        with patch.object(self.transport,'upload',side_effect=uncertain):
            with self.assertRaises(RuntimeError):self.transport_generated(gen)
        with o.upload_lock(self.sealed):
            with self.assertRaises((w.Stop,o.Failure)):g.scan_journals(self.sealed,o)
    def test_concurrent_generation_output_lease(self):
        pub=self.produce()
        with o.upload_lock(self.sealed):
            with self.assertRaises(o.Failure):self.generate(pub)
    def test_upload_ack_loss_preserves_intent_and_prohibits_retransmission(self):
        pub=self.produce();gen=self.generate(pub);upload=self.transport.upload
        def lost(path,name):upload(path,name);raise RuntimeError('ack lost')
        with patch.object(self.transport,'upload',side_effect=lost):
            with self.assertRaises(RuntimeError):self.transport_generated(gen)
        self.assertEqual(len(self.transport.objects),1)
        with patch.object(self.transport,'upload',side_effect=AssertionError('blind retransmission')):
            with self.assertRaises(v.Stop):self.transport_generated(gen)
        self.assertEqual(len(self.transport.objects),1)
    def test_exact_version_metadata_mismatch(self):
        pub=self.produce();gen=self.generate(pub)
        with patch.object(self.transport,'info',return_value={'fileId':'WRONG'}):
            with self.assertRaises(o.Failure):self.transport_generated(gen)
        self.assertEqual(len(self.transport.objects),1)
    def test_ciphertext_readback_mismatch(self):
        pub=self.produce();gen=self.generate(pub);self.transport.corrupt_download=True
        with self.assertRaises(o.Failure):self.transport_generated(gen)
        self.assertFalse(list(self.sealed.rglob('upload-receipt.json')))
    def test_upload_start_expired_before_generation(self):
        pub=self.produce();r=w.read_json(pub['receipt_path']);later=w.timestamp(r['backup_started_at_utc'])+dt.timedelta(seconds=901)
        with self.assertRaises(w.Stop):self.generate(pub,clock=lambda:later)
    def test_readback_deadline_preserves_receipt_but_blocks_acceptance(self):
        pub=self.produce();gen=self.generate(pub);original=o.upload
        def complete(package,transport):
            h=original(package,transport)
            self.enterContext(patch.object(v,'now',return_value=w.timestamp(gen['specification']['backup_started_at_utc'])+dt.timedelta(seconds=3601)))
            # freshness's default clock is bound; patch its guard explicitly.
            self.enterContext(patch.object(v,'freshness',side_effect=v.Stop('freshness_deadline_exceeded')));return h
        with patch.object(o,'upload',side_effect=complete):
            with self.assertRaises(v.Stop):self.transport_generated(gen)
        self.assertEqual(len(self.transport.objects),2);self.assertTrue(list(self.sealed.rglob('upload-receipt.json')));self.assertFalse(list(self.sealed.rglob('transport-qualification.json')))
    def test_preflight_failure_precedes_capture(self):
        with self.assertRaises(w.Stop):q.produce({'operation_id':self.op},self.adapter,binding_check=self.actor,preflight=lambda:False)
        self.assertEqual(self.adapter.calls,0)
    def test_adapter_helper_pin_rejected(self):
        self.adapter.helper_sha256='0'*64
        with self.assertRaises(w.Stop):self.produce()
        self.assertEqual(self.adapter.calls,0)
    def test_binding_change_after_capture_preserves_stage(self):
        calls=[]
        def check():
            calls.append(1);return dict(w.PRODUCTION,inode=1) if len(calls)>2 else dict(w.PRODUCTION)
        with self.assertRaises(w.Stop):q.produce({'operation_id':self.op},self.adapter,binding_check=check,preflight=lambda:True)
        self.assertEqual(self.adapter.calls,1)
    def test_helper_pin_change_blocks_generation(self):
        pub=self.produce()
        with self.assertRaises(w.Stop):g.generate(self.request(pub),specification_directory=self.root/'spec',output=self.sealed,offhost=o,binding_check=self.actor,helper_check=lambda:{'offhost':'0'*64,'recovery':'0'*64},recipient_check=lambda:w.RECIPIENT_PATH.read_text().strip())
    def test_expired_uploader_blocks_generation(self):
        pub=self.produce();req=self.request(pub);req['uploader_expiration_utc']=w.now().isoformat()
        with self.assertRaises(w.Stop):g.generate(req,specification_directory=self.root/'spec',output=self.sealed,offhost=o,binding_check=self.actor,helper_check=self.helper,recipient_check=lambda:w.RECIPIENT_PATH.read_text().strip())
    def test_recipient_change_blocks_generation(self):
        pub=self.produce();w.RECIPIENT_PATH.write_text('wrong')
        with self.assertRaises(w.Stop):self.generate(pub)
    def test_qualification_directory_symlink_rejected(self):
        (self.output/('.qualification-'+self.op)).symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(w.Stop):self.produce()
        self.assertEqual(self.adapter.calls,0)
    def test_publication_directory_fsync_failure_never_retries(self):
        original=w.syncdir
        def hook(event):
            if event=='after_final_rename':
                def failure(path):
                    if Path(path)==self.output:raise OSError('synthetic final directory fsync failure')
                    return original(path)
                self.enterContext(patch.object(w,'syncdir',side_effect=failure))
        with self.assertRaises(OSError):self.produce(hook=hook)
        self.assertEqual(self.adapter.calls,1)
        self.assertFalse(list(self.output.glob('.qualification-*/publication.json')))
    def process_crash(self,event):
        pid=os.fork()
        if pid==0:
            try:
                def hook(phase):
                    if phase==event:os._exit(71)
                self.produce(hook=hook)
            except BaseException:os._exit(72)
            os._exit(0)
        waited,status=os.waitpid(pid,0);self.assertEqual(waited,pid);self.assertEqual(os.waitstatus_to_exitcode(status),71)
        workspace=self.output/('.qualification-'+self.op);self.assertTrue((workspace/'started.json').exists());self.assertFalse((workspace/'publication.json').exists())
        with self.assertRaises(w.Stop):self.produce()
        self.assertEqual({p.name:o.sha(p) for p in self.bundle.iterdir() if p.is_file()},self.original)
    def test_process_crash_before_final_publication(self):self.process_crash('before_final_publication')
    def test_process_crash_after_final_publication(self):self.process_crash('after_final_rename')
    def test_concurrent_producer_lock_blocks_capture(self):
        with w.lock(self.output):
            with self.assertRaises(w.Stop):self.produce()
        self.assertEqual(self.adapter.calls,0)
    def test_sanitized_retained_shape_without_trusted_origin_is_rejected(self):
        unit='saaoe-backup.service';inv='de62b16e127347fb84d686ead74ee974';identity='20261115T003643Z-c0f3a48e';commit=w.CONTRACT['COMMIT']
        rows=[{'__REALTIME_TIMESTAMP':'1794703003525460','UNIT':unit,'INVOCATION_ID':inv,'MESSAGE_ID':'7d4958e842da4a758f6c1cdc7b36dcc5','_PID':'1'},
        {'__REALTIME_TIMESTAMP':'1794703004645232','_SYSTEMD_UNIT':unit,'_SYSTEMD_INVOCATION_ID':inv,'_PID':'75033','MESSAGE':json.dumps({'published':identity,'commit':commit,'integrity':'ok','application_health':'not_tested'})},
        {'__REALTIME_TIMESTAMP':'1794703004669053','UNIT':unit,'INVOCATION_ID':inv,'JOB_RESULT':'done','_PID':'1'}]
        with self.assertRaises(w.Stop):w.correlate(rows,unit,'2026-11-15T00:36:43.478041+00:00','2026-11-15T00:36:44.742960+00:00',identity,commit,boot_id='e'*32)

    def test_freshness_rechecked_after_journal_scan(self):
        pub=self.produce();receipt=w.read_json(pub['receipt_path']);counter=[];scan=g.scan_journals
        def slow(*args):
            scan(*args);counter.append(1)
        def clock():return w.timestamp(receipt['backup_started_at_utc'])+dt.timedelta(seconds=901) if counter else w.now()
        with patch.object(g,'scan_journals',side_effect=slow):
            with self.assertRaisesRegex(w.Stop,'deadline'):self.generate(pub,clock=clock)
        self.assertFalse((w.DRAFT_ROOT/self.op).exists())
    def test_qualification_present_before_final_publication(self):
        observed=[]
        def hook(event):
            if event=='before_final_publication':
                files=list((self.output/('.qualification-'+self.op)/'capture').iterdir())
                self.assertEqual(len(files),1);self.assertTrue((files[0]/'snapshot-qualification.json').is_file());observed.append(event)
        self.produce(hook=hook);self.assertEqual(observed,['before_final_publication'])

    def test_qualification_modified_before_publication_is_rejected(self):
        def hook(event):
            if event=='after_qualification_write':
                capture=self.output/('.qualification-'+self.op)/'capture';bundle=next(capture.iterdir());p=bundle/'snapshot-qualification.json';e=json.loads(p.read_text());e['integrity']='bad';p.write_text(json.dumps(e))
        with self.assertRaises(w.Stop):self.produce(hook=hook)
        self.assertEqual(len([p for p in self.output.iterdir() if p.is_dir() and not p.name.startswith('.')]),1)
    def test_database_modified_at_final_rename_boundary_is_rejected(self):
        def hook(event):
            if event=='before_final_publication':
                capture=self.output/('.qualification-'+self.op)/'capture';bundle=next(capture.iterdir());p=bundle/'database.sqlite3'
                with p.open('ab') as f:f.write(b'tamper')
        with self.assertRaises(w.Stop):self.produce(hook=hook)
        self.assertEqual(len([p for p in self.output.iterdir() if p.is_dir() and not p.name.startswith('.')]),1)

    def test_root_adoption_requires_actual_root(self):
        if os.geteuid()==0:self.skipTest('nonroot rejection check')
        with self.assertRaises(w.Stop):adoption.handoff_to_actor(str(w.SPEC_ROOT/self.op/'operation.json'),'0'*64,self.op,start_bound=w.now().isoformat(),expected_artifacts={},approved_uploader={},context_check=lambda:True)

if __name__=='__main__':unittest.main()
