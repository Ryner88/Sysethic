"""Strict v3 specification generator. Library only; no transport execution."""
import hashlib,json,os,re,types
from pathlib import Path
import workflow_common as w

REQUEST_FIELDS={'operation_id','bundle_path','producer_receipt_path','producer_receipt_sha256','uploader_key_name','uploader_key_id_sha256','uploader_expiration_utc'}

def scan_journals(output,offhost):
    # Match v3: authoritative helper schemas, under output/package locks. Never
    # reconcile, create a missing old journal/lock, or repair a receipt.
    scope=types.SimpleNamespace(bucket=w.CONTRACT['BUCKET'],prefix='production/backups/')
    for p in output.iterdir():
        w.no_links(p)
        if p.name=='.upload.lock':continue
        w.require(p.is_dir() and not p.name.startswith('.pending-'),'unfinished_or_unexpected_package')
        w.private_dir(p);seal=w.read_json(p/'seal.json')
        if p.name==w.CONTRACT['LEGACY_ID'] and seal.get('upload_protocol') is None:continue
        w.require(seal.get('upload_protocol')==2,'legacy_package_requires_review')
        w.require(all((p/name).is_file() for name in ['.upload.lock','upload-intent.json','upload-receipt.json']),'unfinished_package_requires_review')
        for name in ['.upload.lock','upload-intent.json','upload-receipt.json']:w.private_file(p/name)
        with offhost.upload_lock(p):
            package,record,cipher=offhost.upload_package(p)
            before=w.read_json(p/'upload-intent.json');state=offhost.upload_intent(package,record,scope,create=False)
            w.require(state==before and state['ciphertext_status']==state['marker_status']=='acknowledged' and record['package_id']==p.name,'unresolved_protocol2_operation')
            completion=state['completion'];w.timestamp(completion['remote_verified_at'])
            marker=w.digest((json.dumps(completion,sort_keys=True,indent=2)+'\n').encode())
            w.require(w.read_json(p/'upload-receipt.json')==dict(completion,completion_file_id=state['completion_file_id'],completion_sha256=marker),'receipt_binding_mismatch')

def generate(request,*,specification_directory,output,offhost,binding_check,helper_check,recipient_check,clock=w.now,attempt_observer=None,attempt_binding=None):
    w.exact(request,REQUEST_FIELDS);op=w.operation(request['operation_id']);w.hash_value(request['uploader_key_id_sha256'])
    w.require(isinstance(request['uploader_key_name'],str) and re.fullmatch('sysethic-production-uploader-[A-Za-z0-9_-]+',request['uploader_key_name']) is not None,'uploader_name')
    current=clock();expiry=w.timestamp(request['uploader_expiration_utc']);w.require((expiry-current).total_seconds()>=7200,'uploader_margin')
    w.require(callable(helper_check) and helper_check()=={'offhost':w.CONTRACT['OFFHOST_SHA'],'recovery':w.CONTRACT['RECOVERY_SHA']},'helper_pin_changed')
    source=w.binding_guard(binding_check)
    receipt=w.read_receipt(request['producer_receipt_path'],request['producer_receipt_sha256'])
    w.require(receipt['operation_id']==op and receipt['source']==source,'producer_binding_changed')
    identity=w.bundle_id(receipt['bundle_id']);bundle=w.private_dir(request['bundle_path'])
    w.require(str(bundle)==str(w.SNAPSHOTS/identity)==receipt['bundle_path'],'exact_bundle_path_required')
    manifest=w.read_json(bundle/'manifest.json');verification=w.read_json(bundle/'verification.json');evidence=w.read_json(bundle/'snapshot-qualification.json');hashes=w.bundle_hashes(bundle)
    w.check_evidence(evidence,manifest,verification,hashes,identity,receipt['backup_started_at_utc'],receipt['backup_completed_at_utc'])
    for field,name in [('qualification_sha256','snapshot-qualification.json'),('manifest_sha256','manifest.json'),('database_sha256','database.sqlite3'),('release_sha256','release.tar.gz'),('verification_sha256','verification.json')]:
        w.require(receipt[field]==hashes[name],'producer_hash_changed')
    w.require(w.timestamp(evidence['backup_completed_at_utc'])<=current and (current-w.timestamp(evidence['backup_started_at_utc'])).total_seconds()<=900,'upload_start_deadline')
    w.require(w.timestamp(receipt['final_publication_observed_utc'])<=current and w.timestamp(receipt['final_publication_observed_utc'])>=w.timestamp(evidence['backup_completed_at_utc']),'publication_timestamp')
    w.require(callable(recipient_check),'recipient_checker_required')
    recipient=recipient_check();w.require(recipient==w.CONTRACT['RECIPIENT'],'recipient_changed')
    # Actor code must not traverse the root-private authoritative attempt root.
    # The callback response is checked here; the root controller separately
    # requires both observations in its own state and rechecks before adoption.
    attempt=w.canonical(w.ATTEMPTS/('fresh-transport-'+op))
    def attempt_check(phase):
        if attempt_observer is None:
            w.require(attempt_binding is None,'attempt_observer_required');w.no_links(attempt);w.require(not os.path.lexists(attempt),'attempt_path_occupied');return
        w.require(callable(attempt_observer),'attempt_observer_required');w.exact(attempt_binding,{'authorization_sha256','capture_evidence_sha256'})
        for value in attempt_binding.values():w.hash_value(value)
        observed=attempt_observer(phase);expected={'format':'sysethic-root-attempt-observation-v1','operation_id':op,'attempt_directory':str(attempt),'phase':phase,**attempt_binding,'transport_authorized':False}
        w.require(type(observed) is dict and observed==expected and observed.get('transport_authorized') is False,'attempt_observation_binding')
    attempt_check('before-draft')
    w.require(str(w.no_links(specification_directory))==str(w.DRAFT_ROOT/op),'fixed_draft_destination_required')
    directory=w.no_links(specification_directory);w.private_dir(directory.parent);w.require(not os.path.lexists(directory),'specification_directory_occupied')
    with offhost.upload_lock(w.private_dir(output)):
        scan_journals(Path(output),offhost)
        w.binding_guard(binding_check);attempt_check('before-publication')
        current=clock();w.require(w.timestamp(evidence['backup_completed_at_utc'])<=current and (current-w.timestamp(evidence['backup_started_at_utc'])).total_seconds()<=900,'upload_start_deadline')
        w.require((expiry-current).total_seconds()>=7200,'uploader_margin')
        spec={'format':'sysethic-fresh-transport-v1','operation_id':op,'bundle_id':identity,'bundle_path':str(bundle),'manifest_sha256':hashes['manifest.json'],'database_sha256':hashes['database.sqlite3'],'release_sha256':hashes['release.tar.gz'],'qualification_path':str(bundle/'snapshot-qualification.json'),'qualification_sha256':hashes['snapshot-qualification.json'],'recipient_path':str(w.RECIPIENT_PATH),'recipient':recipient,'recipient_sha256':hashlib.sha256(recipient.encode()).hexdigest(),'offhost_helper_sha256':w.CONTRACT['OFFHOST_SHA'],'recovery_helper_sha256':w.CONTRACT['RECOVERY_SHA'],'attempt_directory':str(attempt),'production_database_path':source['database_path'],'production_database_device':source['device'],'production_database_inode':source['inode'],'deployment_path':source['deployment_path'],'deployment_commit':source['commit'],'backup_started_at_utc':evidence['backup_started_at_utc'],'backup_completed_at_utc':evidence['backup_completed_at_utc'],'upload_start_max_age_seconds':900,'readback_max_age_seconds':3600,'bucket_id':w.CONTRACT['BUCKET'],'bucket_name':w.CONTRACT['BUCKET_NAME'],'authorized_key_prefix':'production/','destination_prefix':'production/backups/','uploader_key_name':request['uploader_key_name'],'uploader_key_id_sha256':request['uploader_key_id_sha256'],'uploader_expiration_utc':request['uploader_expiration_utc'],'uploader_minimum_remaining_seconds':7200}
        w.exact(spec,w.CONTRACT['SPEC_FIELDS']);w.require(w.bundle_hashes(bundle)==hashes,'bundle_changed_during_generation')
        directory.mkdir(mode=0o700);w.syncdir(directory.parent)
        w.publish_json(directory/'operation.json',spec);spec_hash=w.sha(directory/'operation.json')
        # Separate read pass: hash rather than trusting the serializer's buffer.
        w.require(w.sha(directory/'operation.json')==spec_hash and w.read_json(directory/'operation.json')==spec,'specification_publication_changed')
        w.publish_json(directory/'specification-anchor.json',{'specification_sha256':spec_hash,'producer_receipt_sha256':request['producer_receipt_sha256'],'verification_sha256':hashes['verification.json'],'created_at_utc':current.isoformat(),'transport_execution_authorized':False})
        return {'specification_path':str(directory/'operation.json'),'specification_sha256':spec_hash,'specification':spec,'transport_execution_authorized':False}
