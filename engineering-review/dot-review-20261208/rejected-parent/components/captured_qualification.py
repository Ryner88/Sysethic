"""Finish an existing, root-observed capture. Never captures or starts a unit.
The read-only root capsule binds the original start, actual invocation, retained
journal, exact artifact hashes and supported local verification. One exclusive
claim makes interruption uncertain; no resume or replacement is implemented.
"""
import os,stat,hashlib,json
from pathlib import Path
import workflow_common as w
ROOT_UID=0
ROOT_GID=0
FIELDS={'format','operation_id','source','backup_started_at_utc','capture_completed_at_utc','boot_id','unit','pid','invocation_id','bundle_id','artifact_sha256','journal_rows','verification','local_verified_at_utc','transport_execution_authorized','source_service_invocation_id','attestation_sha256','reference_sha256','application_versions','release_files','operation_budget'}
def validate(proof,*,clock=w.now):
 w.exact(proof,FIELDS);op=w.operation(proof['operation_id']);w.require(op!='133fedbee82d3ddfa7d4e7bd50339ebe','historical_operation_forbidden')
 w.require(proof['format']=='sysethic-root-captured-evidence-v1' and proof['source']==w.PRODUCTION and proof['transport_execution_authorized'] is False,'capture_proof_binding')
 w.require(proof['unit']==w.CAPTURE_UNIT and type(proof['pid']) is int and proof['pid']>1,'capture_proof_identity');w.require(isinstance(proof['invocation_id'],str) and __import__('re').fullmatch('[a-f0-9]{32}',proof['invocation_id']) is not None,'capture_proof_invocation')
 a,b,c=map(w.timestamp,[proof['backup_started_at_utc'],proof['capture_completed_at_utc'],proof['local_verified_at_utc']]);w.require(a<=b<=c<=clock() and (clock()-a).total_seconds()<=900,'capture_proof_time')
 w.require(__import__('re').fullmatch('[a-f0-9]{32}',proof['source_service_invocation_id']) is not None,'capture_source_invocation');w.hash_value(proof['attestation_sha256']);w.hash_value(proof['reference_sha256']);w.require(type(proof['release_files']) is dict and len(proof['release_files'])==36,'capture_release_inventory');
 for value in proof['release_files'].values():w.hash_value(value)
 versions=proof['application_versions'];w.require(type(versions) is dict and set(versions)=={'python','packages'} and versions['python']=='3.12.3' and type(versions['packages']) is list and len(versions['packages'])==28,'capture_application_inventory');w.require(w.digest(json.dumps(versions['packages']).encode())=='888b612ec8dc6f13a59609b6533c580f71814c2ad3f12a1f7229ced247ec61f3','capture_application_inventory_digest')
 budget=proof['operation_budget'];w.exact(budget,{'started_monotonic_ns','deadline_monotonic_ns','used'});w.require(all(type(budget[k]) is int and budget[k]>0 for k in ('started_monotonic_ns','deadline_monotonic_ns')) and 0<budget['deadline_monotonic_ns']-budget['started_monotonic_ns']<=240000000000,'capture_budget_deadline');w.exact(budget['used'],{'metadata','content','directories','namespace','tracked','symlinks'});w.require(all(type(v) is int and v>=0 for v in budget['used'].values()),'capture_budget_counts')
 identity=w.bundle_id(proof['bundle_id']);w.require(identity not in {'20261010T010740Z-a79bb5cc','20261107T011110Z-d16792fa','20261115T003643Z-c0f3a48e'},'historical_bundle_prohibited')
 hashes=proof['artifact_sha256'];w.require(type(hashes) is dict and {'database.sqlite3','release.tar.gz','manifest.json','verification.json'}<=hashes.keys() and set(hashes)<={'database.sqlite3','release.tar.gz','manifest.json','verification.json','database.sqlite3-wal','database.sqlite3-shm'},'capture_proof_artifacts')
 for value in hashes.values():w.hash_value(value)
 correlated=w.correlate(proof['journal_rows'],proof['unit'],proof['backup_started_at_utc'],proof['capture_completed_at_utc'],identity,w.PRODUCTION['commit'],boot_id=proof['boot_id'])
 w.require(correlated['invocation_id']==proof['invocation_id'] and all(r['origin']!='worker' or r['pid']==str(proof['pid']) for r in correlated['records']),'capture_proof_journal_identity')
 checked=proof['verification'];w.require(type(checked) is dict and checked.get('bundle')==identity and checked.get('commit')==w.PRODUCTION['commit'] and checked.get('integrity')==checked.get('schema_preflight')=='ok','capture_proof_verification')
 return correlated

def read_capsule(fd,digest,*,clock=w.now):
 import fcntl
 w.hash_value(digest);before=os.fstat(fd);w.require(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid)==(ROOT_UID,ROOT_GID) and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1 and 0<before.st_size<=1024*1024,'root_capsule_metadata');flags=fcntl.fcntl(fd,fcntl.F_GETFL);w.require(flags&os.O_ACCMODE==os.O_RDONLY and not flags&getattr(os,'O_PATH',0),'root_capsule_readonly')
 raw=os.pread(fd,1024*1024+1,0);sig=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_mtime_ns,s.st_ctime_ns)
 w.require(len(raw)==before.st_size and sig(before)==sig(os.fstat(fd)) and w.digest(raw)==digest,'root_capsule_changed');proof=w.parse(raw);validate(proof,clock=clock);return proof

def finish(request,proof_fd,proof_sha256,*,binding_check,preflight,clock=w.now,hook=lambda event:None):
 w.exact(request,{'operation_id'});op=w.operation(request['operation_id']);proof=read_capsule(proof_fd,proof_sha256,clock=clock);w.require(proof['operation_id']==op,'capture_proof_operation');source=w.binding_guard(binding_check);w.require(callable(preflight) and preflight() is True,'preflight_required');root=w.private_dir(w.SNAPSHOTS)
 with w.lock(root):
  workspace=w.private_dir(root/('.qualification-'+op));capture=w.private_dir(workspace/'capture')
  w.require(not any(os.path.lexists(workspace/n) for n in ('failure.json','publication.json','qualification-claim.json')),'qualification_already_used_no_retry')
  started=w.read_json(workspace/'started.json');w.require(started=={'operation_id':op,'backup_started_at_utc':proof['backup_started_at_utc'],'source':source,'unit':w.CAPTURE_UNIT,'automatic_retry_authorized':False},'conservative_start_evidence_changed')
  w.publish_json(workspace/'qualification-claim.json',{'operation_id':op,'root_capture_evidence_sha256':proof_sha256,'state':'QUALIFICATION_PENDING_NO_RETRY','automatic_retry_authorized':False})
  try:
   candidates=list(capture.iterdir());w.require(len(candidates)==1 and candidates[0].name==proof['bundle_id'],'capture_namespace_changed');bundle=w.private_dir(candidates[0]);identity=bundle.name;hashes=w.bundle_hashes(bundle);w.require(hashes==proof['artifact_sha256'],'capture_artifacts_changed');manifest=w.read_json(bundle/'manifest.json');w.require(manifest['versions']==proof['application_versions'] and manifest['release_files']==proof['release_files'],'captured_manifest_reference_changed');verification=w.read_json(bundle/'verification.json');w.require({k:v for k,v in verification.items() if k!='verified_at'}=={k:v for k,v in proof['verification'].items() if k!='verified_at'} and w.timestamp(verification['verified_at'])<=w.timestamp(proof['verification']['verified_at'])<=w.timestamp(proof['local_verified_at_utc']),'local_verification_changed');journal=validate(proof,clock=clock);w.binding_guard(binding_check)
   started=proof['backup_started_at_utc'];completed=clock().isoformat();w.interval(started,completed,identity,manifest['created_at'])
   evidence={'format':'sysethic-snapshot-qualification-v1','bundle':identity,'commit':source['commit'],'backup_started_at_utc':started,'backup_completed_at_utc':completed,'manifest_sha256':hashes['manifest.json'],'artifact_sha256':{n:hashes[n] for n in ['database.sqlite3','release.tar.gz']},'schema_sha256':manifest['schema_sha256'],'verification_sha256':hashes['verification.json'],'integrity':'ok','schema_preflight':'ok','archive_allowlist':'ok','configuration_included':False,'source_device':source['device'],'source_inode':source['inode'],'auxiliary_file_sha256':{n:h for n,h in hashes.items() if n.endswith(('-wal','-shm'))}}
   w.check_evidence(evidence,manifest,verification,hashes,identity,started,completed);hook('before_qualification');w.publish_json(bundle/'snapshot-qualification.json',evidence);qualified=w.bundle_hashes(bundle);w.require({n:h for n,h in qualified.items() if n!='snapshot-qualification.json'}==hashes,'capture_changed_during_qualification')
   for path in bundle.iterdir():
    with path.open('rb') as f:os.fsync(f.fileno())
   w.syncdir(bundle);w.binding_guard(binding_check);final=w.no_links(root/identity);hook('before_publication');w.require(w.bundle_hashes(bundle)==qualified,'capture_changed_before_publication');w.rename_exclusive(bundle,final);hook('after_publication');w.syncdir(root);w.syncdir(capture);w.require(w.bundle_hashes(final)==qualified,'published_bundle_changed');published=clock().isoformat()
   receipt={'format':'sysethic-qualified-publication-v1','operation_id':op,'bundle_id':identity,'bundle_path':str(final),'backup_started_at_utc':started,'backup_completed_at_utc':completed,'qualification_sha256':qualified['snapshot-qualification.json'],'manifest_sha256':qualified['manifest.json'],'database_sha256':qualified['database.sqlite3'],'release_sha256':qualified['release.tar.gz'],'verification_sha256':qualified['verification.json'],'source':source,'journal':journal,'final_publication_observed_utc':published,'status':'SNAPSHOT_QUALIFIED'}
   hook('before_receipt');w.publish_json(workspace/'publication.json',receipt);return {'receipt_path':str(workspace/'publication.json'),'receipt_sha256':w.sha(workspace/'publication.json'),'bundle_path':str(final),'operation_id':op}
  except BaseException as error:
   try:w.publish_json(workspace/'failure.json',{'status':'HOLD','error_type':type(error).__name__,'automatic_retry_authorized':False})
   except BaseException:pass
   raise
