"""Library-only qualified publication. No CLI or production entry point.

Trusted adapter must run exactly one pinned recovery backup into private capture
storage, collect retained journal records and perform supported isolated verify.
No file in a final published bundle is subsequently changed by this component.
"""
import os
from pathlib import Path
import workflow_common as w

def produce(request,adapter,*,binding_check,preflight,clock=w.now,hook=lambda event:None,start_bound=None):
    w.exact(request,{'operation_id'});op=w.operation(request['operation_id'])
    w.require(callable(preflight) and preflight() is True,'preflight_required')
    w.require(adapter.helper_sha256==w.CONTRACT['RECOVERY_SHA'],'recovery_adapter_pin')
    source=w.binding_guard(binding_check);root=w.private_dir(w.SNAPSHOTS)
    with w.lock(root):
        workspace=w.no_links(root/('.qualification-'+op))
        w.require(not os.path.lexists(workspace),'operation_already_exists_no_retry');workspace.mkdir(mode=0o700);w.syncdir(root)
        try:
            capture=workspace/'capture';capture.mkdir(mode=0o700);w.syncdir(workspace)
            unit=w.CAPTURE_UNIT
            started=clock().isoformat() if start_bound is None else start_bound
            w.require(w.timestamp(started)<=clock() and (clock()-w.timestamp(started)).total_seconds()<=900,'invalid_conservative_start_bound')
            w.publish_json(workspace/'started.json',{'operation_id':op,'backup_started_at_utc':started,'source':source,'unit':unit,'automatic_retry_authorized':False})
            w.binding_guard(binding_check);hook('before_capture')
            adapter.capture(capture,unit,started)  # Exactly one invocation. No retry loop.
            captured=clock().isoformat();hook('after_capture')
            candidates=list(capture.iterdir());w.require(len(candidates)==1,'multiple_or_missing_candidate_bundles')
            bundle=w.private_dir(candidates[0]);identity=w.bundle_id(bundle.name)
            w.require(identity not in {'20261010T010740Z-a79bb5cc','20261107T011110Z-d16792fa','20261115T003643Z-c0f3a48e'},'historical_bundle_prohibited')
            w.require(not (bundle/'snapshot-qualification.json').exists(),'preexisting_qualification')
            journal=w.correlate(adapter.journal(unit,started,captured),unit,started,captured,identity,source['commit'],boot_id=adapter.journal_boot_id)
            hashes=w.bundle_hashes(bundle);manifest=w.read_json(bundle/'manifest.json');verification=w.read_json(bundle/'verification.json')
            checked=adapter.verify(bundle)
            w.require(isinstance(checked,dict) and checked.get('bundle')==identity and checked.get('commit')==source['commit'] and checked.get('integrity')==checked.get('schema_preflight')=='ok','supported_local_verification_failed')
            w.require(w.bundle_hashes(bundle)==hashes,'bundle_changed_during_verify');w.binding_guard(binding_check)
            completed=clock().isoformat();w.interval(started,completed,identity,manifest['created_at'])
            w.require((w.timestamp(completed)-w.timestamp(started)).total_seconds()<=900,'qualification_expired_no_replacement')
            evidence={'format':'sysethic-snapshot-qualification-v1','bundle':identity,'commit':source['commit'],'backup_started_at_utc':started,'backup_completed_at_utc':completed,'manifest_sha256':hashes['manifest.json'],'artifact_sha256':{n:hashes[n] for n in ['database.sqlite3','release.tar.gz']},'schema_sha256':manifest['schema_sha256'],'verification_sha256':hashes['verification.json'],'integrity':'ok','schema_preflight':'ok','archive_allowlist':'ok','configuration_included':False,'source_device':source['device'],'source_inode':source['inode'],'auxiliary_file_sha256':{n:h for n,h in hashes.items() if n.endswith(('-wal','-shm'))}}
            w.check_evidence(evidence,manifest,verification,hashes,identity,started,completed)
            hook('before_qualification_write');w.publish_json(bundle/'snapshot-qualification.json',evidence);hook('after_qualification_write')
            qualified=w.bundle_hashes(bundle)
            w.require({n:h for n,h in qualified.items() if n!='snapshot-qualification.json'}==hashes and w.read_json(bundle/'snapshot-qualification.json')==evidence,'qualification_or_bundle_changed_before_publication')
            for p in bundle.iterdir():
                with p.open('rb') as f:os.fsync(f.fileno())
            w.syncdir(bundle);w.binding_guard(binding_check)
            final=w.no_links(root/identity);w.require(not os.path.lexists(final),'final_bundle_occupied')
            hook('before_final_publication');w.require(w.bundle_hashes(bundle)==qualified,'bundle_changed_before_rename');w.rename_exclusive(bundle,final);hook('after_final_rename')
            w.syncdir(root);w.syncdir(capture);published=clock().isoformat();hook('after_publication_fsync')
            w.require(w.bundle_hashes(final)==qualified,'published_bundle_changed')
            receipt={'format':'sysethic-qualified-publication-v1','operation_id':op,'bundle_id':identity,'bundle_path':str(final),'backup_started_at_utc':started,'backup_completed_at_utc':completed,'qualification_sha256':qualified['snapshot-qualification.json'],'manifest_sha256':qualified['manifest.json'],'database_sha256':qualified['database.sqlite3'],'release_sha256':qualified['release.tar.gz'],'verification_sha256':qualified['verification.json'],'source':source,'journal':journal,'final_publication_observed_utc':published,'status':'SNAPSHOT_QUALIFIED'}
            hook('before_publication_receipt');w.publish_json(workspace/'publication.json',receipt)
            return {'receipt_path':str(workspace/'publication.json'),'receipt_sha256':w.sha(workspace/'publication.json'),'bundle_path':str(final),'operation_id':op}
        except BaseException as error:
            # No deletion, replacement snapshot, journal reset or automatic recovery.
            try:w.publish_json(workspace/'failure.json',{'status':'HOLD','error_type':type(error).__name__,'automatic_retry_authorized':False})
            except BaseException:pass
            raise
