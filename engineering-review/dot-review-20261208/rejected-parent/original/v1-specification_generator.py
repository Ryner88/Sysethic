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

def generate(request,*,specification_directory,output,offhost,binding_check,helper_check,recipient_check,clock=w.now):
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
    attempt=w.no_links(w.ATTEMPTS/('fresh-transport-'+op));w.require(not os.path.lexists(attempt),'attempt_path_occupied')
    directory=w.no_links(specification_directory);w.private_dir(directory.parent);w.require(not os.path.lexists(directory),'specification_directory_occupied')
    with offhost.upload_lock(w.private_dir(output)):
        scan_journals(Path(output),offhost)
        w.binding_guard(binding_check);w.require(not os.path.lexists(attempt),'attempt_path_occupied')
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

def adopt_root_specification(source,expected_sha256,directory):
    """Separate root-only handoff after review; never executes transport.

    Generator/journal validation runs as saaoe. This exclusive copy creates the
    root-owned specification required by v3, without chowning its source/evidence.
    """
    import pwd,stat,json
    w.require(os.geteuid()==0,'authenticated_root_adoption_required')
    recipient=w.no_links(w.RECIPIENT_PATH);ri=recipient.lstat()
    w.require(stat.S_ISREG(ri.st_mode) and ri.st_uid in {0,pwd.getpwnam('atlas').pw_uid} and stat.S_IMODE(ri.st_mode)==0o600 and ri.st_nlink==1 and recipient.read_text().strip()==w.CONTRACT['RECIPIENT'],'recipient_changed')
    actor=pwd.getpwnam('saaoe');source=w.no_links(source);info=source.lstat()
    w.require(info.st_uid==actor.pw_uid and stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and info.st_size<=65536,'unsafe_actor_specification')
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        opened=os.fstat(stream.fileno());data=stream.read(65537);after=os.fstat(stream.fileno())
    w.require((opened.st_dev,opened.st_ino,opened.st_size,opened.st_mtime_ns)==(info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns),'actor_specification_changed')
    w.require(w.digest(data)==w.hash_value(expected_sha256),'actor_specification_hash_changed');spec=w.parse(data);w.exact(spec,w.CONTRACT['SPEC_FIELDS'])
    directory=w.no_links(directory);p=directory.parent.stat()
    w.require(p.st_uid==p.st_gid==0 and stat.S_IMODE(p.st_mode)==0o700 and not os.path.lexists(directory),'root_adoption_path')
    w.require(not os.path.lexists(w.no_links(spec['attempt_directory'])),'attempt_path_occupied')
    directory.mkdir(mode=0o700);w.syncdir(directory.parent)
    fd=os.open(directory/'operation.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
    w.require(w.sha(directory/'operation.json')==expected_sha256,'root_specification_hash_changed')
    w.publish_json(directory/'adoption.json',{'source_sha256':expected_sha256,'adopted_at_utc':w.now().isoformat(),'transport_execution_authorized':False})
    return {'specification_path':str(directory/'operation.json'),'specification_sha256':expected_sha256,'transport_execution_authorized':False}
