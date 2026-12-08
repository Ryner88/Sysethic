"""Offline synthetic fixtures only. No production data, credentials, age identity or B2."""
import contextlib
import ctypes
import copy
import datetime as dt
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import signal
import time
import warnings
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parent / 'fixtures'
sys.path.insert(0, str(REPO))
from tests import test_offhost_recovery as fixture
from tests.test_offhost_retry import FileB2

candidate_path = Path(__file__).resolve().parents[1] / 'original/v3_transport.py'
module_spec = importlib.util.spec_from_file_location('candidate', candidate_path)
c = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(c)
o = fixture.offhost


def publish_pid_atomically(path):
    temporary=path.with_name(path.name+'.'+str(os.getpid())+'.ready')
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        data=str(os.getpid()).encode()
        while data:
            count=os.write(fd,data);assert count>0;data=data[count:]
        os.fsync(fd)
    finally:os.close(fd)
    os.link(temporary,path)  # Complete contents become visible exclusively.
    temporary.unlink()


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket.socket, 'connect', side_effect=AssertionError('Real network forbidden')))
        fixture.OffhostTests.setUp(self)
        self.enterContext(patch.object(c, 'SNAPSHOTS', self.output))
        self.enterContext(patch.object(c, 'ATTEMPTS', self.root / 'attempts'))
        c.ATTEMPTS.mkdir(mode=0o700)
        manifest = json.loads((self.bundle / 'manifest.json').read_text())
        self.enterContext(patch.object(c, 'COMMIT', manifest['commit']))
        self.transport.bucket, self.transport.prefix = c.BUCKET, c.PREFIX
        original_info = self.transport.info
        self.enterContext(patch.object(self.transport, 'info', side_effect=lambda identity: dict(original_info(identity), uploadTimestamp=int(c.now().timestamp()*1000))))
        current = c.now()
        started, completed = current - dt.timedelta(seconds=30), current
        self.spec = {
            'format': 'sysethic-fresh-transport-v1', 'operation_id': 'b' * 32,
            'bundle_id': self.bundle.name, 'bundle_path': str(self.bundle),
            'manifest_sha256': o.sha(self.bundle / 'manifest.json'),
            'database_sha256': manifest['sha256']['database.sqlite3'],
            'release_sha256': manifest['sha256']['release.tar.gz'],
            'qualification_path': str(self.bundle / 'snapshot-qualification.json'), 'qualification_sha256': '0' * 64,
            'recipient_path': str(c.RECIPIENT_PATH), 'recipient': c.RECIPIENT,
            'recipient_sha256': hashlib.sha256(c.RECIPIENT.encode()).hexdigest(),
            'offhost_helper_sha256': c.OFFHOST_SHA, 'recovery_helper_sha256': c.RECOVERY_SHA,
            'attempt_directory': str(c.ATTEMPTS / ('fresh-transport-' + 'b' * 32)),
            'production_database_path': '/opt/saaoe/data/saaoe.db',
            'production_database_device': 64770, 'production_database_inode': 572213,
            'deployment_path': '/opt/saaoe', 'deployment_commit': manifest['commit'],
            'backup_started_at_utc': started.isoformat(), 'backup_completed_at_utc': completed.isoformat(),
            'upload_start_max_age_seconds': 900, 'readback_max_age_seconds': 3600,
            'bucket_id': c.BUCKET, 'bucket_name': c.BUCKET_NAME,
            'authorized_key_prefix': c.KEY_PREFIX, 'destination_prefix': c.PREFIX,
            'uploader_key_name': 'sysethic-production-uploader-SYNTHETIC',
            'uploader_key_id_sha256': hashlib.sha256(b'SYNTHETIC_ID').hexdigest(),
            'uploader_expiration_utc': (current + dt.timedelta(hours=24)).isoformat(timespec='milliseconds'),
            'uploader_minimum_remaining_seconds': 7200
        }
        evidence = {
            'format': 'sysethic-snapshot-qualification-v1', 'bundle': self.spec['bundle_id'],
            'commit': self.spec['deployment_commit'], 'backup_started_at_utc': self.spec['backup_started_at_utc'],
            'backup_completed_at_utc': self.spec['backup_completed_at_utc'],
            'manifest_sha256': self.spec['manifest_sha256'], 'artifact_sha256': manifest['sha256'],
            'schema_sha256': manifest['schema_sha256'], 'verification_sha256': o.sha(self.bundle / 'verification.json'),
            'integrity': 'ok', 'schema_preflight': 'ok', 'archive_allowlist': 'ok',
            'configuration_included': False, 'source_device': 64770, 'source_inode': 572213,
            'auxiliary_file_sha256': {p.name:o.sha(p) for p in self.bundle.iterdir() if p.name in {'database.sqlite3-wal','database.sqlite3-shm'}}
        }
        Path(self.spec['qualification_path']).write_text(json.dumps(evidence))
        self.spec['qualification_sha256'] = o.sha(self.spec['qualification_path'])
        c.validate_spec(self.spec)

    def run_transport(self):
        # age-double emits a synthetic header/archive, not real encryption.
        return c.transport_package(self.spec, o, self.transport, age=str(self.age),
                                   output=self.sealed, owners={os.geteuid()}, permission_guard=lambda:None)

    def test_effective_database_selection_filters_other_environment_values(self):
        raw=b'UNRELATED_SECRET=synthetic-do-not-log\0SAAOE_DB_PATH=/missing\0SAAOE_DATABASE_PATH='+str(self.db).encode()+b'\0'
        self.assertEqual(c.selected_database_path(io.BytesIO(raw),str(self.root)),self.db.resolve())
        with self.assertRaisesRegex(c.Stop,'unverified'):
            c.selected_database_path(io.BytesIO(b'UNRELATED_SECRET=synthetic\0'),str(self.root))
        with self.assertRaisesRegex(c.Stop,'not_local_path'):
            c.selected_database_path(io.BytesIO(b'SAAOE_DATABASE_PATH=sqlite://user:secret@host/db\0'),str(self.root))

    def test_valid_exact_spec_and_package(self):
        self.assertIs(c.validate_spec(self.spec), self.spec)
        self.assertEqual(c.validate_bundle(self.spec, {os.geteuid()}), self.bundle)

    def test_unknown_missing_and_duplicate_fields_rejected(self):
        for spec in [dict(self.spec, unexpected=True), {k:v for k,v in self.spec.items() if k != 'database_sha256'}]:
            with self.assertRaisesRegex(c.Stop, 'unknown_or_missing'): c.validate_spec(spec)
        with self.assertRaisesRegex(c.Stop, 'duplicate_json'): c.parse('{"a":1,"a":2}')

    def test_hash_syntax_and_fixed_helper_prefix_recipient_identity_rejected(self):
        for key,value in [('manifest_sha256',''),('offhost_helper_sha256','1'*64),
                          ('recipient','age1WRONG'),('production_database_inode',1),
                          ('destination_prefix','production/elsewhere/'),('readback_max_age_seconds',9999)]:
            changed=dict(self.spec); changed[key]=value
            with self.assertRaises(c.Stop): c.validate_spec(changed)

    def test_changed_manifest_database_release_or_evidence_rejected(self):
        for key in ['manifest_sha256','database_sha256','release_sha256','qualification_sha256']:
            changed=dict(self.spec); changed[key]='1'*64
            with self.assertRaisesRegex(c.Stop,'source_hash'): c.validate_bundle(changed,{os.geteuid()})

    def test_missing_bundle_rejected_without_discovery(self):
        spec=dict(self.spec,bundle_path=str(self.output/'MISSING'))
        with self.assertRaises(FileNotFoundError): c.validate_bundle(spec,{os.geteuid()})
        self.assertFalse((self.output/'MISSING').exists())

    def test_missing_artifact_and_symlink_rejected(self):
        database=self.bundle/'database.sqlite3'; moved=self.root/'saved.db'; database.rename(moved)
        with self.assertRaisesRegex(c.Stop,'incomplete'): c.validate_bundle(self.spec,{os.geteuid()})
        database.symlink_to(moved)
        with self.assertRaisesRegex(c.Stop,'symlink'): c.validate_bundle(self.spec,{os.geteuid()})

    def test_qualification_binding_cannot_be_replaced_with_matching_file_hash(self):
        path=Path(self.spec['qualification_path']); q=json.loads(path.read_text()); q['source_inode']=1
        path.write_text(json.dumps(q)); self.spec['qualification_sha256']=o.sha(path)
        with self.assertRaisesRegex(c.Stop,'qualification_binding'): c.validate_bundle(self.spec,{os.geteuid()})

    def test_nonempty_wal_blocks_transport(self):
        (self.bundle/'database.sqlite3-wal').write_bytes(b'synthetic uncheckpointed content')
        with self.assertRaisesRegex(c.Stop,'nonempty_wal'): c.validate_bundle(self.spec,{os.geteuid()})
        self.assertFalse(self.transport.objects)

    def test_sidecar_hash_change_is_bound_by_qualification(self):
        path=self.bundle/'database.sqlite3-shm'
        raw=bytearray(path.read_bytes()); raw[-1]^=1; path.write_bytes(raw)
        with self.assertRaisesRegex(c.Stop,'qualification_binding'): c.validate_bundle(self.spec,{os.geteuid()})

    def test_unknown_evidence_field_rejected_even_with_new_hash(self):
        path=Path(self.spec['qualification_path']); q=json.loads(path.read_text()); q['secret']='synthetic-only'
        path.write_text(json.dumps(q)); self.spec['qualification_sha256']=o.sha(path)
        with self.assertRaisesRegex(c.Stop,'unknown_or_missing_evidence'): c.validate_bundle(self.spec,{os.geteuid()})

    def test_historical_bundle_and_variable_attempt_path_rejected(self):
        for spec in [dict(self.spec,bundle_id='20261107T011110Z-d16792fa'),
                     dict(self.spec,attempt_directory=str(c.ATTEMPTS/'other'))]:
            with self.assertRaises(c.Stop): c.validate_spec(spec)

    def test_attempt_guard_is_exclusive_and_retains_evidence(self):
        path=Path(self.spec['attempt_directory']); c.guard_attempt(path,'a'*64)
        original=(path/'attempt-intent.json').read_bytes()
        with self.assertRaisesRegex(c.Stop,'occupied'): c.guard_attempt(path,'a'*64)
        self.assertEqual((path/'attempt-intent.json').read_bytes(),original)
        self.assertEqual(path.stat().st_mode&0o777,0o700)
        self.assertEqual((path/'attempt-intent.json').stat().st_mode&0o777,0o600)

    def test_concurrent_attempt_guard_has_one_winner(self):
        path=Path(self.spec['attempt_directory']); barrier=threading.Barrier(2); outcomes=[]
        def run():
            barrier.wait()
            try: c.guard_attempt(path,'a'*64); outcomes.append('won')
            except c.Stop: outcomes.append('blocked')
        threads=[threading.Thread(target=run) for _ in range(2)]
        for t in threads:t.start()
        for t in threads:t.join(5); self.assertFalse(t.is_alive())
        self.assertCountEqual(outcomes,['won','blocked'])

    def test_symlink_attempt_cannot_redirect_writes(self):
        path=Path(self.spec['attempt_directory']); path.symlink_to(self.root/'absent')
        with self.assertRaisesRegex(c.Stop,'symlink'): c.guard_attempt(path,'a'*64)
        self.assertFalse((self.root/'absent').exists())

    def test_success_uses_two_versions_and_complete_durable_receipt(self):
        result=self.run_transport()
        self.assertEqual(result['status'],'UPLOAD_READBACK_VERIFIED')
        self.assertEqual(len(self.transport.objects),2)
        package=Path(result['package_path'])
        self.assertEqual(c.sha(package/'upload-receipt.json'),result['receipt_sha256'])
        self.assertEqual(json.loads((package/'seal.json').read_text())['configuration_included'],False)
        state=json.loads((package/'upload-intent.json').read_text())
        self.assertEqual((state['ciphertext_status'],state['marker_status']),('acknowledged','acknowledged'))

    def test_pending_journal_blocks_second_candidate_invocation_without_upload(self):
        original=self.transport.upload
        def lost_ack(path,name): original(path,name); raise RuntimeError('synthetic lost acknowledgement')
        with patch.object(self.transport,'upload',side_effect=lost_ack):
            with self.assertRaises(RuntimeError): self.run_transport()
        self.assertEqual(len(self.transport.objects),1)
        with patch.object(self.transport,'upload',side_effect=AssertionError('No retransmission permitted')):
            with self.assertRaisesRegex(c.Stop,'unfinished'): self.run_transport()
        self.assertEqual(len(self.transport.objects),1)

    def test_fabricated_receipt_does_not_clear_pending_journal(self):
        def unknown(path,name): raise RuntimeError('synthetic uncertainty')
        with patch.object(self.transport,'upload',side_effect=unknown):
            with self.assertRaises(RuntimeError): self.run_transport()
        package=next(p for p in self.sealed.iterdir() if p.is_dir())
        (package/'upload-receipt.json').write_text('{}')
        with self.assertRaisesRegex(c.Stop,'uncertain_protocol2'): c.scan_packages(self.sealed,o)

    def test_crash_before_receipt_blocks_candidate_and_requires_explicit_reconciliation(self):
        with patch.object(o,'publish_upload_receipt',side_effect=RuntimeError('synthetic crash before receipt')):
            with self.assertRaises(RuntimeError): self.run_transport()
        self.assertEqual(len(self.transport.objects),2)
        with patch.object(self.transport,'upload',side_effect=AssertionError('Never retransmit')):
            with self.assertRaisesRegex(c.Stop,'unfinished'): self.run_transport()
        self.assertEqual(len(self.transport.objects),2)

    def test_missing_authoritative_upload_timestamp_blocks_acceptance(self):
        original_info=self.transport.info
        def missing(identity):
            value=original_info(identity); value.pop('uploadTimestamp',None); return value
        with patch.object(self.transport,'info',side_effect=missing):
            with self.assertRaisesRegex(c.Stop,'upload_timestamp'): self.run_transport()
        self.assertEqual(len(self.transport.objects),2)
        self.assertFalse(list(self.sealed.rglob('transport-qualification.json')))

    def test_readback_mismatch_never_uploads_marker_or_accepts_receipt(self):
        self.transport.corrupt_download=True
        with self.assertRaisesRegex(o.Failure,'remote_ciphertext'): self.run_transport()
        self.assertEqual(len(self.transport.objects),1)
        self.assertFalse(any(p.name=='upload-receipt.json' for p in self.sealed.rglob('*')))

    def test_completion_marker_readback_mismatch_preserves_acknowledged_journal(self):
        original=self.transport.download
        def corrupt_marker(identity,destination):
            original(identity,destination)
            if self.transport.names[int(identity)-1].endswith('complete.json'):
                with Path(destination).open('ab') as stream: stream.write(b'tampered')
        with patch.object(self.transport,'download',side_effect=corrupt_marker):
            with self.assertRaisesRegex(o.Failure,'completion_marker'): self.run_transport()
        self.assertEqual(len(self.transport.objects),2)
        package=next(p for p in self.sealed.iterdir() if p.is_dir())
        state=json.loads((package/'upload-intent.json').read_text())
        self.assertEqual(state['marker_status'],'acknowledged')
        self.assertFalse((package/'upload-receipt.json').exists())

    def test_completed_package_corruption_blocks_new_operation(self):
        result=self.run_transport(); package=Path(result['package_path'])
        with (package/'recovery.tar.gz.age').open('ab') as stream: stream.write(b'tampered')
        with self.assertRaisesRegex(c.Stop,'invalid_protocol2_package'): c.scan_packages(self.sealed,o)

    def test_offline_help_never_opens_operational_paths_or_prompts(self):
        with patch.object(sys,'argv',['candidate']), contextlib.redirect_stdout(io.StringIO()):
            with patch.object(c,'guard_attempt',side_effect=AssertionError('No attempt')):
                with patch.object(c.getpass,'getpass',side_effect=AssertionError('No credentials')):
                    c.main()

    def test_output_lock_rejects_concurrent_execution(self):
        with o.upload_lock(self.sealed):
            with self.assertRaisesRegex(o.Failure,'upload_operation_locked'): self.run_transport()
        self.assertFalse(self.transport.objects)

    def test_completed_package_is_not_resealed(self):
        self.run_transport(); count=len(self.transport.objects)
        with patch.object(o,'seal',side_effect=AssertionError('Never reseal')):
            with self.assertRaisesRegex(c.Stop,'no_reseal'): self.run_transport()
        self.assertEqual(len(self.transport.objects),count)

    def test_deadline_boundaries_and_future_time(self):
        start=c.timestamp(self.spec['backup_started_at_utc'])
        c.freshness(self.spec,first_upload=True,clock=lambda:start+dt.timedelta(seconds=900))
        with self.assertRaisesRegex(c.Stop,'freshness'): c.freshness(self.spec,True,clock=lambda:start+dt.timedelta(seconds=901))
        with self.assertRaisesRegex(c.Stop,'freshness'): c.freshness(self.spec,False,clock=lambda:start+dt.timedelta(seconds=3601))
        with self.assertRaisesRegex(c.Stop,'future'): c.freshness(self.spec,clock=lambda:start)

    def test_final_readback_deadline_failure_preserves_receipt_without_acceptance(self):
        actual=o.upload
        def complete_then_expire(package,transport):
            value=actual(package,transport)
            self.enterContext(patch.object(c,'freshness',side_effect=c.Stop('freshness_deadline_exceeded')))
            return value
        with patch.object(o,'upload',side_effect=complete_then_expire):
            with self.assertRaisesRegex(c.Stop,'freshness'): self.run_transport()
        self.assertEqual(len(self.transport.objects),2)
        self.assertEqual(len(list(self.sealed.rglob('upload-receipt.json'))),1)
        self.assertFalse(list(self.sealed.rglob('transport-qualification.json')))

    def test_expiry_authority_and_minimum_operating_margin(self):
        expiry=c.timestamp(self.spec['uploader_expiration_utc'])
        class FakeBase:
            def __init__(self,*args,**kwargs):
                self.api='https://api001.backblazeb2.com'; self.account_id='synthetic'; self.bucket=c.BUCKET; self.token='SYNTHETIC'
                self.request('https://api.backblazeb2.com/b2api/v4/b2_authorize_account')
            def request(self,url,*args,**kwargs):
                if url.endswith('b2_authorize_account'): return {'applicationKeyExpirationTimestamp':int(expiry.timestamp()*1000)}
                return {'buckets':[{'bucketName':c.BUCKET_NAME}]}
        fake=types.SimpleNamespace(B2=FakeBase)
        c.transport_class(fake,self.spec,parent_guard=lambda:None)()
        changed=dict(self.spec,uploader_expiration_utc=(expiry+dt.timedelta(seconds=1)).isoformat())
        with self.assertRaisesRegex(c.Stop,'expiry_mismatch'): c.transport_class(fake,changed,parent_guard=lambda:None)()
        near=dict(self.spec,uploader_minimum_remaining_seconds=90000)
        with self.assertRaisesRegex(c.Stop,'margin'): c.transport_class(fake,near,parent_guard=lambda:None)()

    def test_slow_upload_url_fetch_cannot_evade_upload_start_deadline(self):
        start=c.timestamp(self.spec['backup_started_at_utc']); current=[start+dt.timedelta(seconds=890)]
        expiry=c.timestamp(self.spec['uploader_expiration_utc']); posts=[]
        class FakeBase:
            def __init__(self,*args,**kwargs):
                self.api='https://api001.backblazeb2.com'; self.account_id='synthetic'; self.bucket=c.BUCKET; self.token='SYNTHETIC'
                self.request('https://api.backblazeb2.com/b2api/v4/b2_authorize_account')
            def request(self,url,*args,**kwargs):
                if url.endswith('b2_authorize_account'): return {'applicationKeyExpirationTimestamp':int(expiry.timestamp()*1000)}
                if url.endswith('b2_get_upload_url'):
                    current[0]=start+dt.timedelta(seconds=901)
                    return {'uploadUrl':'https://pod-050-1045-06.backblaze.com/upload'}
                if url.endswith('/upload'): posts.append(url); return 'SYNTHETIC'
                return {'buckets':[{'bucketName':c.BUCKET_NAME}]}
            def upload(self,path,name):
                url=self.request(self.api+'/b2api/v2/b2_get_upload_url')['uploadUrl']
                return self.request(url)
        transport=c.transport_class(types.SimpleNamespace(B2=FakeBase),self.spec,clock=lambda:current[0],parent_guard=lambda:None)()
        with self.assertRaisesRegex(c.Stop,'freshness'): transport.upload(self.secret,'synthetic-object')
        self.assertFalse(posts)

    def test_child_harness_never_logs_supplied_synthetic_credentials(self):
        log=self.root/'child-result.json'
        with patch.object(c,'child_transport',return_value={'status':'UPLOAD_READBACK_VERIFIED','synthetic':True}):
            result=c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',log)
        self.assertTrue(result['synthetic'])
        self.assertNotIn('SYNTHETIC_ID',log.read_text())
        self.assertNotIn('SYNTHETIC_SECRET',log.read_text())

    def test_real_child_crash_retains_one_shot_guard_and_cannot_resume(self):
        attempt=c.guard_attempt(self.spec['attempt_directory'],'a'*64)
        def crash(*args): os._exit(73)
        with patch.object(c,'child_transport',side_effect=crash):
            with self.assertRaisesRegex(c.Stop,'child_failed_no_retry'):
                c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',attempt/'child-result.json')
        self.assertTrue((attempt/'attempt-intent.json').exists())
        with self.assertRaisesRegex(c.Stop,'occupied'): c.guard_attempt(attempt,'a'*64)
        self.assertFalse(self.transport.objects)

    def test_preserved_tree_changes_detected_without_atime_dependency(self):
        root=self.root/'historical'; root.mkdir(mode=0o700); (root/'evidence').write_text('synthetic')
        before=c.preservation_fingerprint([root]); (root/'evidence').read_text()
        self.assertEqual(before,c.preservation_fingerprint([root]))
        (root/'evidence').write_text('changed')
        self.assertNotEqual(before,c.preservation_fingerprint([root]))


class RepairTests(unittest.TestCase):
    setUp = CandidateTests.setUp
    run_transport = CandidateTests.run_transport

    def test_invalid_completed_journals_block_authentication_and_sealing(self):
        result=self.run_transport(); package=Path(result['package_path'])
        path=package/'upload-intent.json'; original=json.loads(path.read_text())
        bad=[]
        bad.append(dict(original,format=1))
        bad.append(dict(original,unexpected=True))
        for field in ['ciphertext_file_id','completion_file_id']:
            for value in [None,'',123,'x'*1025]: bad.append(dict(original,**{field:value}))
        bad.append(dict(original,ciphertext_status='ready'))
        bad.append(dict(original,marker_status='pending'))
        changed=copy.deepcopy(original); changed['binding']['snapshot_sha256']='0'*64; bad.append(changed)
        changed=copy.deepcopy(original); changed['completion']['ciphertext_file_id']='other'; bad.append(changed)
        for state in bad:
            with self.subTest(fields=[k for k in state if state[k]!=original.get(k)]):
                path.write_text(json.dumps(state))
                auth=unittest.mock.Mock(side_effect=AssertionError('Remote request forbidden'))
                with patch.object(o,'seal',side_effect=AssertionError('Sealing forbidden')):
                    with self.assertRaises(c.Stop):
                        c.transport_package(self.spec,o,transport_factory=auth,age=str(self.age),output=self.sealed,owners={os.geteuid()},permission_guard=lambda:None)
                auth.assert_not_called()
        path.write_text(json.dumps(original))
        with patch.object(o,'upload_intent',wraps=o.upload_intent) as validator:
            c.scan_packages(self.sealed,o)
            self.assertIs(validator.call_args.kwargs['create'],False)

    def test_parent_guard_prevents_observed_loss_before_remote_request(self):
        calls=[]
        class FakeBase:
            def __init__(self,*args,**kwargs): self.request('https://api.backblazeb2.com/b2api/v4/b2_authorize_account')
            def request(self,*args,**kwargs): calls.append('REMOTE'); return {}
        guard=unittest.mock.Mock(side_effect=c.Stop('controller_lost'))
        with self.assertRaisesRegex(c.Stop,'controller_lost'):
            c.transport_class(types.SimpleNamespace(B2=FakeBase),self.spec,parent_guard=guard)()
        self.assertFalse(calls)

    def test_parent_guard_is_mandatory(self):
        with self.assertRaisesRegex(c.Stop,'parent_guard_required'):
            c.transport_class(types.SimpleNamespace(B2=object),self.spec)

    def test_prompt_warning_never_reaches_fallback_input_or_worker(self):
        for warning_on in [1,2]:
            terminal=io.StringIO(); terminal.fileno=lambda:0
            count=[0]
            def prompt(prompt,stream=None):
                count[0]+=1
                if count[0]==warning_on:
                    return c.getpass.fallback_getpass(prompt,stream)
                return 'SYNTHETIC_ID'
            with patch.object(c,'open',create=True,return_value=contextlib.nullcontext(terminal)):
                with patch.object(c.os,'isatty',return_value=True):
                    with patch.object(c.getpass,'getpass',side_effect=prompt):
                        with patch.object(c.getpass,'_raw_input',return_value='SYNTHETIC_SECRET') as raw:
                            with patch.object(c,'isolated_child',side_effect=AssertionError('No worker')) as worker:
                                with self.assertRaisesRegex(c.Stop,'echo_control'):
                                    c.prompted_child(self.spec,self.root/'not-created.json')
                            worker.assert_not_called()
                        raw.assert_not_called()
            self.assertNotIn('SYNTHETIC_SECRET',terminal.getvalue())
            self.assertFalse((self.root/'not-created.json').exists())

    def test_prompt_failure_stops_before_worker(self):
        for error in [EOFError(),KeyboardInterrupt(),OSError('synthetic terminal failure')]:
            with patch.object(c,'hidden_credentials',side_effect=error):
                with patch.object(c,'isolated_child') as worker:
                    with self.assertRaises(type(error)): c.prompted_child(self.spec,self.root/'not-created.json')
                worker.assert_not_called()

    def test_audit_open_failure_prevents_fork(self):
        with patch.object(c,'open_audit',side_effect=OSError('synthetic open failure')):
            with patch.object(c.os,'fork') as fork:
                with self.assertRaises(OSError): c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'log')
            fork.assert_not_called()

    def _fault_audit(self,method,phase):
        real_open=c.open_audit; real_fsync=os.fsync; real_fork=os.fork
        parent=os.getpid(); children=[]; logs=[]
        marker=self.root/('worker-started-'+method+'-'+str(phase))
        class Log:
            def __init__(self,raw): self.raw=raw; self.phase=0
            def write(self,data):
                self.phase+=1
                if method=='write' and self.phase==phase and os.getpid()==parent: raise OSError('synthetic write failure')
                return self.raw.write(data)
            def flush(self):
                if method=='flush' and self.phase==phase and os.getpid()==parent: raise OSError('synthetic flush failure')
                return self.raw.flush()
            def fileno(self): return self.raw.fileno()
            def close(self):
                self.raw.close()
                if method=='close' and os.getpid()==parent: raise OSError('synthetic close failure')
        def opened(path):
            log=Log(real_open(path)); logs.append(log); return log
        def fsync(fd):
            if method=='fsync' and logs and fd==logs[0].fileno() and logs[0].phase==phase and os.getpid()==parent:
                raise OSError('synthetic fsync failure')
            return real_fsync(fd)
        def fork():
            pid=real_fork()
            if pid>0: children.append(pid)
            return pid
        def worker(*args):
            marker.write_text('synthetic worker ran')
            return {'status':'UPLOAD_READBACK_VERIFIED'}
        with patch.object(c,'open_audit',side_effect=opened),patch.object(c.os,'fsync',side_effect=fsync):
            with patch.object(c.os,'fork',side_effect=fork),patch.object(c,'child_transport',side_effect=worker):
                with self.assertRaises((OSError,c.Stop)):
                    c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/('audit-'+method+'-'+str(phase)))
        if phase==1 and method!='close': self.assertFalse(children)
        if phase<=2 and method!='close': self.assertFalse(marker.exists())
        for pid in children:
            with self.assertRaises(ChildProcessError): os.waitpid(pid,os.WNOHANG)

    def test_audit_write_flush_and_fsync_failure_before_start_and_after_result(self):
        for method in ['write','flush','fsync']:
            for phase in [1,2,3,4]:
                with self.subTest(method=method,phase=phase): self._fault_audit(method,phase)

    def test_audit_descriptor_wrap_failure_closes_descriptor_before_fork(self):
        opened=[]; original=os.open
        def os_open(*args,**kwargs):
            fd=original(*args,**kwargs); opened.append(fd); return fd
        with patch.object(c.os,'open',side_effect=os_open),patch.object(c.os,'fdopen',side_effect=OSError('synthetic fdopen failure')):
            with patch.object(c.os,'fork') as fork:
                with self.assertRaises(OSError):
                    c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'wrap-log')
            fork.assert_not_called()
        for fd in opened:
            with self.assertRaises(OSError): os.fstat(fd)

    def test_audit_directory_sync_failure_prevents_fork(self):
        with patch.object(c,'sync_directory',side_effect=OSError('synthetic directory sync failure')):
            with patch.object(c.os,'fork') as fork:
                with self.assertRaises(OSError):
                    c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'directory-sync-log')
            fork.assert_not_called()

    def test_signal_after_wait_does_not_kill_a_reaped_pid(self):
        real_wait=os.waitpid; real_kill=os.kill; parent=os.getpid(); injected=[]; child_kills=[]
        def wait(pid,options):
            result=real_wait(pid,options)
            if os.getpid()==parent and not injected:
                injected.append(True); real_kill(parent,signal.SIGTERM)
            return result
        def kill(pid,sig):
            if pid!=parent:
                child_kills.append(pid)
                # Never risk signaling a recycled PID in this regression.
                return None
            return real_kill(pid,sig)
        with patch.object(c.os,'waitpid',side_effect=wait),patch.object(c.os,'kill',side_effect=kill):
            with patch.object(c,'child_transport',return_value={'status':'UPLOAD_READBACK_VERIFIED'}):
                with self.assertRaisesRegex(c.Stop,'controller_interrupted'):
                    c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'wait-race-log')
        self.assertTrue(injected)
        self.assertFalse(child_kills)

    def test_audit_close_failure_is_reported_after_child_reaped(self):
        self._fault_audit('close',3)

    def test_cleanup_close_error_still_reaps_worker_and_fails(self):
        real_fork=os.fork; real_close=os.close; real_pidfd_open=os.pidfd_open
        parent=os.getpid(); children=[]; parent_fds=[]; faulted=[]
        def fork():
            pid=real_fork()
            if pid>0: children.append(pid)
            return pid
        def pidfd_open(*args):
            fd=real_pidfd_open(*args); parent_fds.append(fd); return fd
        def close(fd):
            if os.getpid()==parent and fd in parent_fds and not faulted:
                faulted.append(fd); real_close(fd); raise OSError('synthetic cleanup close failure')
            return real_close(fd)
        with patch.object(c.os,'fork',side_effect=fork),patch.object(c.os,'pidfd_open',side_effect=pidfd_open):
            with patch.object(c.os,'close',side_effect=close):
                with patch.object(c,'child_transport',return_value={'status':'UPLOAD_READBACK_VERIFIED'}):
                    with self.assertRaisesRegex(c.Stop,'cleanup_failed'):
                        c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'cleanup-log')
        self.assertTrue(faulted)
        for pid in children:
            with self.assertRaises(ChildProcessError): os.waitpid(pid,os.WNOHANG)

    def test_fork_failure_closes_audit_and_restores_signal_mask(self):
        before=signal.pthread_sigmask(signal.SIG_BLOCK,[])
        logs=[]; original=c.open_audit
        def opened(path):
            log=original(path); logs.append(log); return log
        with patch.object(c,'open_audit',side_effect=opened),patch.object(c.os,'fork',side_effect=OSError('synthetic fork failure')):
            with self.assertRaises(OSError):
                c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'fork-log')
        self.assertTrue(logs[0].closed)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK,[]),before)

    def test_interrupted_controller_kills_and_reaps_worker(self):
        children=[]; real_fork=os.fork
        def fork():
            pid=real_fork()
            if pid>0: children.append(pid)
            return pid
        def worker(spec,key_id,key,parent_pid,parent_fd,permission):
            os.kill(parent_pid,signal.SIGTERM)
            while True: time.sleep(0.01)
        with patch.object(c.os,'fork',side_effect=fork),patch.object(c,'child_transport',side_effect=worker):
            with self.assertRaisesRegex(c.Stop,'controller_interrupted'):
                c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'interrupt-log')
        self.assertEqual(len(children),1)
        with self.assertRaises(ChildProcessError): os.waitpid(children[0],os.WNOHANG)

    def test_failed_parent_death_setup_never_starts_worker(self):
        with patch.object(c,'arm_parent_death',side_effect=c.Stop('synthetic setup failure')):
            with patch.object(c,'child_transport',side_effect=AssertionError('No worker')):
                with self.assertRaisesRegex(c.Stop,'handshake'):
                    c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'setup-failure-log')
        self.assertFalse(self.transport.objects)

    def test_parent_death_is_rearmed_after_gid_and_uid_changes(self):
        events=[]
        def guard(*args): events.append('guard')
        def arm(*args): events.append('arm')
        with patch.dict(os.environ,{},clear=True),patch.object(sys,'path',list(sys.path)):
            with patch.object(c,'check_parent',side_effect=guard),patch.object(c,'arm_parent_death',side_effect=arm):
                with patch.object(c.os,'setgroups',side_effect=lambda x:events.append('groups')):
                    with patch.object(c.os,'setgid',side_effect=lambda x:events.append('gid')):
                        with patch.object(c.os,'setuid',side_effect=lambda x:events.append('uid')):
                            with patch.object(c.importlib,'import_module',side_effect=lambda name:events.append('import') or o):
                                with patch.object(c,'transport_package',return_value={'synthetic':True}):
                                    self.assertTrue(c.child_transport(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',1,2,types.SimpleNamespace(check=lambda:None))['synthetic'])
        self.assertEqual([e for e in events if e!='guard'][:6],['groups','gid','arm','uid','arm','import'])

    def _parent_death_case(self,before_setup=False):
        # This test process becomes a subreaper only for its synthetic descendants.
        # It can therefore wait/reap the worker orphaned by a SIGKILLed controller.
        libc=ctypes.CDLL(None,use_errno=True)
        libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
        old=ctypes.c_int(0)
        self.assertEqual(libc.prctl(37,ctypes.addressof(old),0,0,0),0)
        self.assertEqual(libc.prctl(36,1,0,0,0),0)
        marker=self.root/('before-setup' if before_setup else 'worker-running')
        release=self.root/'release-setup'
        called=self.root/'synthetic-api-called'
        controller=None; worker_pid=None
        def wait_file(path):
            deadline=time.monotonic()+5
            while not path.exists() and time.monotonic()<deadline: time.sleep(0.01)
            self.assertTrue(path.exists(),'synthetic handshake timed out')
        try:
            controller=os.fork()
            if controller==0:
                try:
                    def worker(*args):
                        publish_pid_atomically(marker)
                        while True: time.sleep(0.01)
                    if before_setup:
                        original_arm=c.arm_parent_death
                        def delayed_arm(*args):
                            publish_pid_atomically(marker)
                            deadline=time.monotonic()+5
                            while not release.exists() and time.monotonic()<deadline: time.sleep(0.01)
                            original_arm(*args)
                        c.arm_parent_death=delayed_arm
                        def forbidden_worker(*args):
                            called.write_text('BAD'); return {'status':'UPLOAD_READBACK_VERIFIED'}
                        c.child_transport=forbidden_worker
                    else: c.child_transport=worker
                    c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'killed-controller-log')
                except BaseException: os._exit(1)
                os._exit(0)
            wait_file(marker); worker_pid=int(marker.read_text())
            os.kill(controller,signal.SIGKILL); os.waitpid(controller,0); controller=None
            if before_setup: release.write_text('go')
            deadline=time.monotonic()+5; waited=0; status=None
            while time.monotonic()<deadline:
                waited,status=os.waitpid(worker_pid,os.WNOHANG)
                if waited: break
                time.sleep(0.01)
            self.assertEqual(waited,worker_pid,'worker survived controller loss')
            worker_pid=None
            if not before_setup: self.assertTrue(os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL)
            self.assertFalse(called.exists(),'API callback ran after controller death')
        finally:
            for pid in [worker_pid,controller]:
                if pid:
                    try: os.kill(pid,signal.SIGKILL)
                    except ProcessLookupError: pass
                    try: os.waitpid(pid,0)
                    except ChildProcessError: pass
            self.assertEqual(libc.prctl(36,old.value,0,0,0),0)

    def test_linux_parent_death_signal_kills_worker_and_allows_reaping(self):
        self._parent_death_case()

    def test_controller_death_before_parent_death_setup_blocks_worker(self):
        self._parent_death_case(before_setup=True)


class V3CancellationTests(unittest.TestCase):
    setUp = CandidateTests.setUp
    run_transport = CandidateTests.run_transport

    @contextlib.contextmanager
    def channel(self, initial=b'A'):
        reader,writer=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK)
        descriptors={reader,writer}; owner=c.ControllerPermission(writer)
        try:
            if initial: os.write(writer,initial)
            yield c.WorkerPermission(reader),owner,descriptors
        finally:
            owner.revoke(descriptors)
            for fd in descriptors:
                try: os.close(fd)
                except OSError: pass

    def test_cancel_token_and_repeated_cancellation_are_terminal(self):
        with self.channel() as (permission,owner,descriptors):
            permission.check()
            self.assertEqual(owner.revoke(descriptors),[])
            for _ in range(3):
                with self.assertRaisesRegex(c.Stop,'controller_cancelled'): permission.check()
                self.assertEqual(owner.revoke(descriptors),[])
            extra_reader,extra_writer=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK)
            try:
                owner.revoke(descriptors)
                os.fstat(extra_writer)  # Repeated cancellation cannot close a reused fd.
            finally: os.close(extra_reader); os.close(extra_writer)

    def test_eof_without_cancel_byte_revokes_permission(self):
        with self.channel() as (permission,owner,descriptors):
            permission.check(); fd=owner.fd
            owner.fd=None; owner.revoked=True; descriptors.remove(fd); os.close(fd)
            for _ in range(2):
                with self.assertRaisesRegex(c.Stop,'channel_eof'): permission.check()

    def test_failed_cancel_byte_still_revokes_by_eof(self):
        with self.channel() as (permission,owner,descriptors):
            permission.check(); original=os.write
            def write(fd,data):
                if data==b'C': raise BlockingIOError('synthetic cancellation-byte failure')
                return original(fd,data)
            with patch.object(c.os,'write',side_effect=write):
                self.assertEqual(owner.revoke(descriptors),['BlockingIOError'])
            with self.assertRaisesRegex(c.Stop,'channel_eof'): permission.check()
            self.assertEqual(owner.revoke(descriptors),[])

    def test_malformed_and_uninitialized_channels_never_authorize(self):
        for raw in [b'',b'?',b'AA',b'CA',b'AX',b'G',b'X'*8192]:
            with self.subTest(raw_size=len(raw)):
                with self.channel(raw) as (permission,owner,descriptors):
                    with self.assertRaises(c.Stop): permission.check()
                    self.assertIsNotNone(permission.terminal)
                    with self.assertRaises(c.Stop): permission.check()

    def test_cancelled_guard_blocks_every_new_mock_request(self):
        with self.channel() as (permission,owner,descriptors):
            calls=[]
            class Base:
                def __init__(self,*args,**kwargs): self.request('synthetic-request')
                def request(self,*args,**kwargs): calls.append('BAD'); return {}
            permission.check(); owner.revoke(descriptors)
            with self.assertRaises(c.Stop):
                c.transport_class(types.SimpleNamespace(B2=Base),self.spec,parent_guard=permission.check)()
            self.assertFalse(calls)

    def _refused_termination(self,before_start):
        parent=os.getpid(); real_kill=os.kill; real_fork=os.fork; original_audit=c.audit_record
        children=[]; refusals=[]; entered=self.root/('entered-before' if before_start else 'entered-after')
        attempted=self.root/'forbidden-next-request'
        def fork():
            pid=real_fork()
            if pid>0: children.append(pid)
            return pid
        def kill(pid,sig):
            if os.getpid()==parent and pid!=parent and sig==signal.SIGKILL:
                refusals.append(pid); raise PermissionError('synthetic kill refusal')
            return real_kill(pid,sig)
        def audit(log,value):
            if before_start and value['event']=='worker_ready': raise OSError('synthetic pre-start audit failure')
            return original_audit(log,value)
        def worker(spec,key_id,key,parent_pid,parent_fd,permission):
            entered.write_text('synthetic')
            real_kill(parent_pid,signal.SIGTERM)
            time.sleep(0.05)
            c.worker_guard(permission,parent_pid,parent_fd)
            attempted.write_text('BAD')
            return {'status':'UPLOAD_READBACK_VERIFIED'}
        started=time.monotonic()
        with patch.object(c.os,'fork',side_effect=fork),patch.object(c.os,'kill',side_effect=kill):
            with patch.object(c,'audit_record',side_effect=audit),patch.object(c,'child_transport',side_effect=worker):
                with self.assertRaisesRegex(c.Stop,'cleanup_failed'):
                    c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/('refusal-before' if before_start else 'refusal-after'))
        self.assertLess(time.monotonic()-started,c.CLEANUP_WAIT_SECONDS+1)
        self.assertEqual(len(refusals),1)
        self.assertEqual(entered.exists(),not before_start)
        self.assertFalse(attempted.exists())
        for pid in children:
            with self.assertRaises(ChildProcessError): os.waitpid(pid,os.WNOHANG)

    def test_termination_refusal_before_start_releases_barrier_without_worker(self):
        self._refused_termination(True)

    def test_termination_refusal_after_start_revokes_next_request(self):
        self._refused_termination(False)

    def test_startup_barrier_interruption_never_runs_transport(self):
        real_kill=os.kill; original_audit=c.audit_record; parent=os.getpid()
        entered=self.root/'startup-entered'
        def audit(log,value):
            original_audit(log,value)
            if value['event']=='worker_ready': real_kill(parent,signal.SIGTERM)
        def worker(*args): entered.write_text('BAD'); return {'status':'UPLOAD_READBACK_VERIFIED'}
        with patch.object(c,'audit_record',side_effect=audit),patch.object(c,'child_transport',side_effect=worker):
            with self.assertRaisesRegex(c.Stop,'controller_interrupted'):
                c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'startup-interruption')
        self.assertFalse(entered.exists())

    def _uncertain_upload(self,refuse):
        # A fake remote commits the object before controller cancellation. The
        # durable helper journal must remain pending, with no second transmission.
        package=o.seal(self.bundle,self.sealed,c.RECIPIENT,self.spec['manifest_sha256'],
                       age=str(self.age),evidence_files=[self.spec['qualification_path']])
        # The fixture's canceled age watchdog must finish before the deliberately
        # single-threaded controller forks. Production sealing occurs in the worker.
        for thread in threading.enumerate():
            if isinstance(thread,threading.Timer): thread.join(1)
        self.assertEqual(threading.active_count(),1)
        remote=self.root/('remote-refused' if refuse else 'remote-interrupted')
        parent=os.getpid(); real_kill=os.kill; api_after=self.root/'post-cancel-api'
        class Remote(FileB2):
            bucket,prefix=c.BUCKET,c.PREFIX
            def upload(transport,path,name):
                identity=super().upload(path,name)
                real_kill(parent,signal.SIGTERM)
                time.sleep(0.05)
                permission.check()
                api_after.write_text('BAD')
                return identity
        def worker(spec,key_id,key,parent_pid,parent_fd,granted):
            nonlocal permission
            permission=granted
            o.upload(package,Remote(remote))
            return {'status':'UPLOAD_READBACK_VERIFIED'}
        def kill(pid,sig):
            if refuse and os.getpid()==parent and pid!=parent and sig==signal.SIGKILL:
                raise PermissionError('synthetic kill refusal')
            return real_kill(pid,sig)
        permission=None
        with patch.object(c,'child_transport',side_effect=worker),patch.object(c.os,'kill',side_effect=kill):
            with self.assertRaises(c.Stop):
                c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/('uncertain-refused' if refuse else 'uncertain-interrupted'))
        transport=Remote(remote)
        self.assertEqual(transport.count,1)
        state=json.loads((package/'upload-intent.json').read_text())
        self.assertEqual(state['ciphertext_status'],'pending')
        self.assertIsNone(state['ciphertext_file_id'])
        self.assertFalse((package/'upload-receipt.json').exists())
        self.assertFalse(api_after.exists())
        before=(package/'upload-intent.json').read_bytes()
        with patch.object(transport,'upload',side_effect=AssertionError('Blind retransmission forbidden')) as upload:
            for _ in range(2):
                with self.assertRaisesRegex(o.Failure,'requires_read_only_reconciliation'): o.upload(package,transport)
            upload.assert_not_called()
        self.assertEqual((package/'upload-intent.json').read_bytes(),before)
        self.assertEqual(transport.count,1)

    def test_active_upload_interruption_preserves_uncertain_commit(self):
        self._uncertain_upload(False)

    def test_active_upload_kill_refusal_preserves_uncertain_commit(self):
        self._uncertain_upload(True)

    def test_worker_has_no_inherited_writer_and_channel_is_cloexec(self):
        def worker(spec,key_id,key,parent_pid,parent_fd,permission):
            c.worker_guard(permission,parent_pid,parent_fd)
            target=os.fstat(permission.fd).st_ino; writers=[]
            for item in Path('/proc/self/fd').iterdir():
                try:
                    fd=int(item.name); info=os.fstat(fd)
                    if info.st_ino==target:
                        import fcntl
                        if fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE != os.O_RDONLY: writers.append(fd)
                except (FileNotFoundError,OSError): pass
            return {'status':'UPLOAD_READBACK_VERIFIED','writers':writers,'inheritable':os.get_inheritable(permission.fd)}
        with patch.object(c,'child_transport',side_effect=worker):
            result=c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'inheritance-log')
        self.assertEqual(result['writers'],[])
        self.assertFalse(result['inheritable'])

    def test_reaping_wait_is_bounded(self):
        started=time.monotonic()
        with patch.object(c,'CLEANUP_WAIT_SECONDS',0.03),patch.object(c.os,'waitpid',return_value=(0,0)):
            with self.assertRaisesRegex(c.Stop,'reap_timeout'): c.wait_worker_bounded(999999)
        self.assertLess(time.monotonic()-started,0.3)

    def test_revocation_precedes_kill_and_wait(self):
        order=[]; revoke=c.ControllerPermission.revoke; real_kill=os.kill; real_wait=os.waitpid
        parent=os.getpid()
        def cancelled(owner,descriptors):
            order.append('revoke'); return revoke(owner,descriptors)
        def kill(pid,sig):
            if os.getpid()==parent and pid!=parent: order.append('kill')
            return real_kill(pid,sig)
        def wait(pid,options):
            if os.getpid()==parent: order.append('wait')
            return real_wait(pid,options)
        def worker(spec,key_id,key,parent_pid,parent_fd,permission):
            real_kill(parent_pid,signal.SIGTERM)
            while True: permission.check(); time.sleep(0.01)
        with patch.object(c.ControllerPermission,'revoke',new=cancelled):
            with patch.object(c.os,'kill',side_effect=kill),patch.object(c.os,'waitpid',side_effect=wait):
                with patch.object(c,'child_transport',side_effect=worker):
                    with self.assertRaises(c.Stop):
                        c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'order-log')
        self.assertLess(order.index('revoke'),order.index('kill'))
        self.assertLess(order.index('revoke'),order.index('wait'))

    def test_channel_eof_cancels_after_controller_crash_without_pdeath_signal(self):
        # Test only: disable the SIGKILL arm to independently exercise EOF. The
        # production code has no switch to disable its mandatory parent-death arm.
        libc=ctypes.CDLL(None,use_errno=True)
        libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
        old=ctypes.c_int(0); self.assertEqual(libc.prctl(37,ctypes.addressof(old),0,0,0),0)
        self.assertEqual(libc.prctl(36,1,0,0,0),0)
        marker=self.root/'eof-worker'; observed=self.root/'eof-observed'
        controller=None; child=None
        try:
            controller=os.fork()
            if controller==0:
                try:
                    c.arm_parent_death=lambda *args:None
                    def worker(spec,key_id,key,parent_pid,parent_fd,permission):
                        publish_pid_atomically(marker)
                        try:
                            while True: permission.check(); time.sleep(0.01)
                        except c.Stop:
                            observed.write_text(permission.terminal or 'guard failed'); raise
                    c.child_transport=worker
                    c.isolated_child(self.spec,'SYNTHETIC_ID','SYNTHETIC_SECRET',self.root/'eof-controller')
                except BaseException: os._exit(1)
                os._exit(0)
            deadline=time.monotonic()+5
            while not marker.exists() and time.monotonic()<deadline: time.sleep(0.01)
            self.assertTrue(marker.exists()); child=int(marker.read_text())
            os.kill(controller,signal.SIGKILL); os.waitpid(controller,0); controller=None
            waited=0; deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                waited,status=os.waitpid(child,os.WNOHANG)
                if waited: break
                time.sleep(0.01)
            self.assertEqual(waited,child); child=None
            self.assertEqual(observed.read_text(),'permission_channel_eof')
        finally:
            for pid in [child,controller]:
                if pid:
                    try: os.kill(pid,signal.SIGKILL)
                    except ProcessLookupError: pass
                    try: os.waitpid(pid,0)
                    except ChildProcessError: pass
            self.assertEqual(libc.prctl(36,old.value,0,0,0),0)


if __name__=='__main__': unittest.main()
