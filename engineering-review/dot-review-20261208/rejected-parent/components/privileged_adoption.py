"""Bounded root authority plus a non-authoritative actor copy. No execution CLI."""
import datetime as dt,json,os,stat
from pathlib import Path
import workflow_common as w
import v3_semantics as semantics
import safe_validation
import secure_directories as directories

PATH_FIELDS={'bundle_path','qualification_path','recipient_path','attempt_directory','production_database_path','deployment_path'}
UPLOADER_FIELDS={'uploader_key_name','uploader_key_id_sha256','uploader_expiration_utc'}
def uploader_authority(authorization):
    # Called on the already-authenticated ROOT authorization, never actor data.
    return {field:authorization[field] for field in UPLOADER_FIELDS}

def validate_uploader(spec,approved):
    w.exact(approved,UPLOADER_FIELDS)
    w.hash_value(approved['uploader_key_id_sha256']);w.timestamp(approved['uploader_expiration_utc'])
    w.require(all(type(spec.get(field)) is str and spec[field]==approved[field] for field in UPLOADER_FIELDS),'uploader_authority_changed')

def validate_specification(data,operation_id,*,start_bound,expected_artifacts,approved_uploader,clock=w.now):
    safe=safe_validation.module();spec=w.parse(data);w.exact(spec,w.CONTRACT['SPEC_FIELDS']);validate_uploader(spec,approved_uploader);w.require(spec['operation_id']==w.operation(operation_id),'operation_binding_changed')
    for name in PATH_FIELDS:w.canonical(spec[name])
    for name in ['bundle_path','qualification_path','recipient_path','attempt_directory']:w.no_links(spec[name])
    # Live production paths are checked by the mandatory root context/binding
    # guard; the pure schema validator never opens the live database.
    safe.validate_spec(spec)
    w.require(not os.path.lexists(w.no_links(spec['attempt_directory'])),'attempt_path_occupied')
    w.require(spec['backup_started_at_utc']==start_bound,'conservative_start_changed')
    safe.freshness(spec,first_upload=True,clock=clock)
    w.require((w.timestamp(spec['uploader_expiration_utc'])-clock()).total_seconds()>=7200,'uploader_margin')
    safe.validate_bundle(spec,{w.WORKER_UID})
    bundle=Path(spec['bundle_path']);actual={}
    for p in bundle.iterdir():
        info=p.lstat();w.require(stat.S_ISREG(info.st_mode) and info.st_uid==w.WORKER_UID and info.st_gid==w.WORKER_GID and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1,'bundle_owner_group_mode');actual[p.name]=hashlib_file(p)
    w.check_evidence(safe.parse(safe_validation.read_data(bundle/'snapshot-qualification.json')),safe.parse(safe_validation.read_data(bundle/'manifest.json')),safe.parse(safe_validation.read_data(bundle/'verification.json')),actual,spec['bundle_id'],spec['backup_started_at_utc'],spec['backup_completed_at_utc'])
    w.require({n:h for n,h in actual.items() if n!='snapshot-qualification.json'}==expected_artifacts,'verified_artifacts_changed')
    return spec

def hashlib_file(p):
    import hashlib
    p=w.canonical(p);parent=directories.open_directory(p.parent);fd=None
    try:
        fd=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent);before=os.fstat(fd)
        w.require(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid)==(w.WORKER_UID,w.WORKER_GID) and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1 and before.st_size<=64*1024*1024,'artifact_owner_or_size');
        digest=hashlib.sha256();remaining=before.st_size
        while remaining:
            chunk=os.read(fd,min(65536,remaining));w.require(bool(chunk),'artifact_truncated');digest.update(chunk);remaining-=len(chunk)
        result=digest.hexdigest()
        after=os.fstat(fd);entry=os.stat(p.name,dir_fd=parent,follow_symlinks=False);signature=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns);w.require(signature(before)==signature(after)==signature(entry),'artifact_changed_during_hash');other=directories.open_directory(p.parent)
        try:w.require((os.fstat(other).st_dev,os.fstat(other).st_ino)==(os.fstat(parent).st_dev,os.fstat(parent).st_ino),'artifact_parent_substituted')
        finally:os.close(other)
        return result
    finally:
        if fd is not None:os.close(fd)
        os.close(parent)
def _require_root():w.require(os.geteuid()==os.getegid()==0,'authenticated_root_uid_gid_required')
def _directory(path,uid,gid):
    fd=directories.open_directory(path)
    try:directories.validate(fd,uid,gid,0o700);return fd
    except BaseException:os.close(fd);raise

def _read(fd,name,uid,gid):
    handle=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        before=os.fstat(handle)
        def safe(s):return stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_gid==gid and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_size<=65536
        w.require(safe(before),'source_owner_group_mode')
        data=b''
        while True:
            part=os.read(handle,65537-len(data));data+=part
            w.require(len(data)<=65536,'specification_size_limit')
            if not part:break
        after=os.fstat(handle);entry=os.stat(name,dir_fd=fd,follow_symlinks=False)
        fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_uid,s.st_gid,s.st_mode,s.st_nlink)
        w.require(safe(after) and fields(before)==fields(after)==fields(entry),'source_race_detected');return data,fields(before)
    finally:os.close(handle)
def _write(fd,name,data,uid,gid):
    handle=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
    try:
        os.fchmod(handle,0o600);os.fchown(handle,uid,gid)
        remaining=memoryview(data)
        while remaining:
            count=os.write(handle,remaining);w.require(count>0,'short_write');remaining=remaining[count:]
        os.fsync(handle)
    finally:os.close(handle)
    os.fsync(fd)
def _same_path(path,fd,uid,gid):
    other=_directory(path,uid,gid)
    try:w.require((os.fstat(other).st_dev,os.fstat(other).st_ino)==(os.fstat(fd).st_dev,os.fstat(fd).st_ino),'destination_substitution')
    finally:os.close(other)

def seal_actor_specification(source,expected_sha256,operation_id,*,start_bound,expected_artifacts,approved_uploader,context_check,clock=w.now):
    """Validate actor draft and create the root-owned v3 authority exclusively."""
    _require_root();op=w.operation(operation_id)
    w.require(str(w.no_links(source))==str(w.DRAFT_ROOT/op/'operation.json'),'draft_source_allowlist')
    w.require(callable(context_check) and context_check() is True,'root_context_required')
    source_fd=_directory(w.DRAFT_ROOT/op,w.WORKER_UID,w.WORKER_GID);root_fd=_directory(w.SPEC_ROOT,0,0);target_fd=None
    try:
        data,identity=_read(source_fd,'operation.json',w.WORKER_UID,w.WORKER_GID);w.require(w.digest(data)==w.hash_value(expected_sha256),'source_hash_changed')
        validate_specification(data,op,start_bound=start_bound,expected_artifacts=expected_artifacts,approved_uploader=approved_uploader,clock=clock)
        target_fd=directories.create(root_fd,op,0,0)
        _write(target_fd,'operation.json',data,0,0)
        reread,_=_read(target_fd,'operation.json',0,0);w.require(reread==data and w.digest(reread)==expected_sha256,'root_copy_hash_changed')
        again,again_id=_read(source_fd,'operation.json',w.WORKER_UID,w.WORKER_GID);w.require(again==data and again_id==identity,'source_changed_during_seal')
        _same_path(w.SPEC_ROOT,root_fd,0,0);_same_path(w.SPEC_ROOT/op,target_fd,0,0)
        return {'specification_path':str(w.SPEC_ROOT/op/'operation.json'),'specification_sha256':expected_sha256,'operation_id':op,'authoritative_owner':'root:root','transport_execution_authorized':False}
    finally:
        for fd in [source_fd,root_fd,target_fd]:
            if fd is not None:os.close(fd)

def handoff_to_actor(source,expected_sha256,operation_id,*,start_bound,expected_artifacts,approved_uploader,context_check,clock=w.now,hook=lambda stage:None):
    """Root authority remains immutable. Actor copy is never v3's entry spec."""
    _require_root();op=w.operation(operation_id)
    w.require(str(w.no_links(source))==str(w.SPEC_ROOT/op/'operation.json'),'root_source_allowlist')
    w.require(callable(context_check) and context_check() is True,'root_context_required')
    source_fd=_directory(w.SPEC_ROOT/op,0,0);inbox_fd=_directory(w.INBOX_ROOT,w.WORKER_UID,w.WORKER_GID);target_fd=None
    try:
        data,identity=_read(source_fd,'operation.json',0,0);w.require(w.digest(data)==w.hash_value(expected_sha256),'source_hash_changed')
        validate_specification(data,op,start_bound=start_bound,expected_artifacts=expected_artifacts,approved_uploader=approved_uploader,clock=clock)
        # Build entirely inside the root-owned authority directory. The actor
        # cannot replace anything during mkdir/open/metadata/specification writes.
        # An occupied public destination fails before any handoff construction.
        if os.path.lexists(w.INBOX_ROOT/op):raise FileExistsError('attempt_inbox_occupied')
        target_fd=directories.create(source_fd,'actor-handoff',0,0,hook=hook)
        _write(target_fd,'operation.json',data,w.WORKER_UID,w.WORKER_GID)
        reread,_=_read(target_fd,'operation.json',w.WORKER_UID,w.WORKER_GID)
        w.require(reread==data and w.digest(reread)==expected_sha256,'actor_copy_hash_changed')
        again,again_id=_read(source_fd,'operation.json',0,0)
        w.require(again==data and again_id==identity,'root_source_changed')
        hook('before_owner_transition');directories.same_entry(source_fd,'actor-handoff',target_fd)
        os.fchown(target_fd,w.WORKER_UID,w.WORKER_GID);os.fchmod(target_fd,0o700);os.fsync(target_fd)
        directories.same_entry(source_fd,'actor-handoff',target_fd)
        _same_path(w.SPEC_ROOT/op,source_fd,0,0);_same_path(w.INBOX_ROOT,inbox_fd,w.WORKER_UID,w.WORKER_GID)
        # Publish the completed directory atomically; no subsequent metadata
        # changes or writes target the actor-controlled pathname/directory.
        directories.rename_noreplace(source_fd,'actor-handoff',inbox_fd,op)
        hook('destination_created')
        directories.same_entry(inbox_fd,op,target_fd)
        _same_path(w.INBOX_ROOT/op,target_fd,w.WORKER_UID,w.WORKER_GID)
        reread,_=_read(target_fd,'operation.json',w.WORKER_UID,w.WORKER_GID)
        w.require(reread==data,'actor_copy_changed_after_publication')
        record={'operation_id':op,'root_specification_sha256':expected_sha256,'actor_specification_sha256':w.digest(reread),'actor_copy_authoritative':False,'uid':w.WORKER_UID,'gid':w.WORKER_GID,'transport_execution_authorized':False}
        _write(source_fd,'handoff.json',(json.dumps(record,sort_keys=True,indent=2)+'\n').encode(),0,0)
        return dict(record,actor_specification_path=str(w.INBOX_ROOT/op/'operation.json'),root_specification_path=str(source))
    finally:
        for fd in [source_fd,inbox_fd,target_fd]:
            if fd is not None:os.close(fd)
