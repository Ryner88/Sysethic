"""Private workflow primitives. No CLI, credentials, network or snapshot entry point."""
import contextlib,ctypes,datetime as dt,errno,hashlib,json,os,re,stat,pwd
from pathlib import Path

CONTRACT=json.loads(Path(__file__).with_name('v3_contract.json').read_text())
SNAPSHOTS=Path('/var/lib/saaoe-backups')
ATTEMPTS=Path('/var/lib/saaoe-helper-rollbacks')
RECIPIENT_PATH=Path('/home/atlas/sysethic-recipient.txt')
CAPTURE_UNIT='saaoe-qualification-capture.service'
VERIFY_UNIT='saaoe-qualification-verify.service'
RUNTIME_ROOT=Path('/var/lib/saaoe-qualification-v3')
DRAFT_ROOT=RUNTIME_ROOT/'drafts'
SPEC_ROOT=Path('/var/lib/saaoe-helper-rollbacks/coordinated-specifications-v3')
INBOX_ROOT=RUNTIME_ROOT/'inbox'
DISPATCH_ROOT=Path('/var/lib/saaoe-helper-rollbacks/coordinated-dispatch-v3')
AUTH_ROOT=Path('/var/lib/saaoe-helper-rollbacks/coordinated-authorizations-v3')
WORKER_UID=pwd.getpwnam('saaoe').pw_uid
WORKER_GID=pwd.getpwnam('saaoe').pw_gid
PRODUCTION={'database_path':'/opt/saaoe/data/saaoe.db','device':64770,'inode':572213,'deployment_path':'/opt/saaoe','commit':CONTRACT['COMMIT']}
class Stop(RuntimeError):pass
def require(ok,reason):
    if not ok:raise Stop(reason)
def now():return dt.datetime.now(dt.timezone.utc)
def timestamp(s):
    require(isinstance(s,str),'timestamp_type')
    try:t=dt.datetime.fromisoformat(s.replace('Z','+00:00'))
    except ValueError:raise Stop('timestamp_syntax') from None
    require(t.tzinfo is not None and t.utcoffset()==dt.timedelta(0),'utc_required');return t
def exact(value,fields):require(isinstance(value,dict) and set(value)==set(fields),'unknown_or_missing_fields')
def pairs(items):
    d={}
    for k,v in items:require(k not in d,'duplicate_field');d[k]=v
    return d
def parse(data):
    try:return json.loads(data,object_pairs_hook=pairs)
    except (ValueError,UnicodeError):raise Stop('invalid_json') from None
def digest(value):return hashlib.sha256(value).hexdigest()
def hash_value(value):require(isinstance(value,str) and re.fullmatch('[a-f0-9]{64}',value) is not None,'invalid_sha256');return value
def operation(value):require(isinstance(value,str) and re.fullmatch('[a-f0-9]{32}',value) is not None,'invalid_operation_id');return value
def bundle_id(value):require(isinstance(value,str) and re.fullmatch('[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}',value) is not None,'invalid_bundle_id');return value
def canonical(p):
    raw=os.fspath(p);require(isinstance(raw,str) and os.path.isabs(raw) and os.path.normpath(raw)==raw and '..' not in Path(raw).parts,'canonical_absolute_path_required');return Path(raw)
def no_links(p):
    p=canonical(p);require(not any(x.is_symlink() for x in [p,*p.parents]),'absolute_nonsymlink_path_required');return p
def private_dir(p):
    p=no_links(p);s=p.stat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,'private_directory_required');return p
def private_file(p):
    p=no_links(p);s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,'private_file_required');return p
def _private_descriptor(p):
    import secure_directories as directories
    p=canonical(p);parent=directories.open_directory(p.parent)
    try:
        fd=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent);info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1,'private_regular_descriptor_required');return p,parent,fd,info
    except BaseException:
        if 'fd' in locals():os.close(fd)
        os.close(parent);raise

def _descriptor_unchanged(p,parent,fd,before):
    signature=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_gid,s.st_nlink)
    require(signature(before)==signature(os.fstat(fd))==signature(os.stat(p.name,dir_fd=parent,follow_symlinks=False)),'file_changed_during_read')
    import secure_directories as directories
    other=directories.open_directory(p.parent)
    try:require((os.fstat(other).st_dev,os.fstat(other).st_ino)==(os.fstat(parent).st_dev,os.fstat(parent).st_ino),'parent_changed_during_read')
    finally:os.close(other)
def sha(p):
    p,parent,fd,before=_private_descriptor(p)
    try:
        digest=hashlib.sha256();remaining=before.st_size
        while remaining:
            chunk=os.read(fd,min(65536,remaining));require(bool(chunk),'artifact_truncated');digest.update(chunk);remaining-=len(chunk)
        result=digest.hexdigest()
        _descriptor_unchanged(p,parent,fd,before);return result
    finally:os.close(fd);os.close(parent)
def read_json(p):
    p,parent,fd,before=_private_descriptor(p)
    try:
        require(before.st_size<=1024**2,'metadata_size_limit');raw=os.read(fd,1024**2+1);require(len(raw)==before.st_size,'metadata_read_size');_descriptor_unchanged(p,parent,fd,before);return parse(raw)
    finally:os.close(fd);os.close(parent)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def publish_json(p,value):
    p=no_links(p);private_dir(p.parent)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write((json.dumps(value,sort_keys=True,indent=2)+'\n').encode());f.flush();os.fsync(f.fileno())
    syncdir(p.parent)
@contextlib.contextmanager
def lock(root):
    import fcntl
    root=private_dir(root);fd=os.open(root/'.qualification.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,'unsafe_lock')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Stop('operation_locked') from None
        os.fsync(fd);syncdir(root);yield
    finally:os.close(fd)
def rename_exclusive(source,target):
    source=no_links(source);target=no_links(target);require(source.stat().st_dev==target.parent.stat().st_dev,'same_filesystem_required')
    libc=ctypes.CDLL(None,use_errno=True);rename=getattr(libc,'renameat2',None);require(rename is not None,'rename_noreplace_unavailable')
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
    if rename(-100,os.fsencode(source),-100,os.fsencode(target),1):raise Stop('exclusive_rename_failed_'+str(ctypes.get_errno()))

def binding_guard(check):
    require(callable(check),'binding_checker_required');value=check();exact(value,PRODUCTION);require(all(type(value[k]) is type(v) and value[k]==v for k,v in PRODUCTION.items()),'source_binding_changed');return value

def interval(start,end,identity,created):
    a,b=timestamp(start),timestamp(end);require(a<=b,'reversed_interval');i=dt.datetime.strptime(bundle_id(identity).split('-')[0],'%Y%m%dT%H%M%SZ').replace(tzinfo=dt.timezone.utc)
    require(a-dt.timedelta(seconds=1)<=i<=b and a<=timestamp(created)<=b,'bundle_interval_mismatch');return a,b

def correlate(rows,unit,start,end,identity,commit,*,boot_id):
    require(isinstance(rows,list) and 0<len(rows)<=10000,'journal_missing_or_unbounded')
    require(isinstance(boot_id,str) and re.fullmatch('[a-f0-9]{32}',boot_id) is not None,'trusted_boot_id_required')
    a,b=timestamp(start),timestamp(end);require(a<=b,'journal_window_reversed')
    publications=[];invocations=set();seen=[];starts=[];successes=[];done=[]
    for row in rows:
        require(isinstance(row,dict),'journal_record_type')
        require(row.get('_BOOT_ID')==boot_id,'journal_boot_mismatch')
        raw=row.get('__REALTIME_TIMESTAMP');mono=row.get('__MONOTONIC_TIMESTAMP')
        require(isinstance(raw,str) and raw.isdigit() and isinstance(mono,str) and mono.isdigit(),'trusted_journal_timestamps_required')
        t=dt.datetime.fromtimestamp(int(raw)/1000000,dt.timezone.utc);require(a<=t<=b,'journal_outside_capture_window')
        manager=row.get('_PID')=='1' and row.get('_UID')=='0' and row.get('_GID')=='0' and row.get('_SYSTEMD_UNIT')=='init.scope' and row.get('_COMM')=='systemd' and row.get('_EXE') in {'/usr/lib/systemd/systemd','/lib/systemd/systemd'} and row.get('_TRANSPORT')=='journal'
        worker=row.get('_SYSTEMD_UNIT')==unit and row.get('_UID')==str(WORKER_UID) and row.get('_GID')==str(WORKER_GID) and row.get('_TRANSPORT')=='stdout' and isinstance(row.get('_PID'),str) and row['_PID'].isdigit() and int(row['_PID'])>1
        require(manager or worker,'journal_origin_untrusted')
        if manager:
            require(row.get('UNIT')==unit,'manager_unit_mismatch');inv=row.get('INVOCATION_ID')
            require(all(row.get(k) in (None,'done','success') for k in ['JOB_RESULT','UNIT_RESULT','RESULT']),'manager_failure_or_conflict')
        else:
            inv=row.get('_SYSTEMD_INVOCATION_ID')
            require(not any(k in row for k in ['JOB_RESULT','UNIT_RESULT','RESULT']) and row.get('MESSAGE_ID') not in {'7d4958e842da4a758f6c1cdc7b36dcc5','39f53479d3a045ac8e11786248231fbf','7ad2d189f7e94e70a38c781354912448'},'worker_manager_impersonation')
        require(isinstance(inv,str) and re.fullmatch('[a-f0-9]{32}',inv) is not None,'journal_invocation_missing');invocations.add(inv)
        event={'utc':t.isoformat(),'monotonic':int(mono),'invocation_id':inv,'origin':'manager' if manager else 'worker','pid':row['_PID'],'uid':row['_UID'],'gid':row['_GID'],'boot_id':boot_id,'message_id':row.get('MESSAGE_ID')}
        if manager:
            mid=row.get('MESSAGE_ID')
            if mid=='7d4958e842da4a758f6c1cdc7b36dcc5':starts.append(event)
            elif mid=='7ad2d189f7e94e70a38c781354912448':successes.append(event)
            elif mid=='39f53479d3a045ac8e11786248231fbf':
                require(row.get('JOB_RESULT')=='done','manager_job_not_done');done.append(event)
            elif mid in {'be02cf6855d2428ba40df7e9d022f03d','d34d037fff1847e6ae669a370e6947253'}:raise Stop('manager_failed_unit')
        msg=row.get('MESSAGE')
        try:payload=parse(msg) if isinstance(msg,str) and msg.startswith('{') else None
        except Stop:raise Stop('malformed_publication_message') from None
        if isinstance(payload,dict) and 'published' in payload:
            exact(payload,{'published','commit','integrity','application_health'})
            require(worker and payload=={'published':identity,'commit':commit,'integrity':'ok','application_health':'not_tested'},'journal_publication_mismatch');publications.append(event)
        seen.append(event)
    require(len(invocations)==len(publications)==len(starts)==len(successes)==len(done)==1,'journal_ambiguous_or_incomplete')
    ordered=[starts[0],publications[0],successes[0],done[0]]
    require(all(x['monotonic']<=y['monotonic'] and timestamp(x['utc'])<=timestamp(y['utc']) for x,y in zip(ordered,ordered[1:])),'journal_event_order')
    return {'unit':unit,'invocation_id':next(iter(invocations)),'boot_id':boot_id,'helper_private_publication_observed_utc':publications[0]['utc'],'window_start_utc':start,'window_end_utc':end,'records':seen}

def bundle_hashes(bundle):
    bundle=private_dir(bundle);names={p.name for p in bundle.iterdir()};required={'database.sqlite3','release.tar.gz','manifest.json','verification.json'}
    require(required<=names and names-required<={'database.sqlite3-wal','database.sqlite3-shm','snapshot-qualification.json'},'bundle_inventory')
    out={n:sha(bundle/n) for n in sorted(names)}
    for n in ('database.sqlite3-wal','database.sqlite3-shm'):
        if n in names:require((bundle/n).stat().st_size==(0 if n.endswith('-wal') else 32768),'nonempty_or_invalid_sidecar')
    return out

def check_evidence(e,manifest,verification,hashes,identity,start,end):
    exact(e,CONTRACT['EVIDENCE_FIELDS']);interval(start,end,identity,manifest['created_at'])
    expected={'format':'sysethic-snapshot-qualification-v1','bundle':identity,'commit':PRODUCTION['commit'],'backup_started_at_utc':start,'backup_completed_at_utc':end,'manifest_sha256':hashes['manifest.json'],'artifact_sha256':{n:hashes[n] for n in ['database.sqlite3','release.tar.gz']},'schema_sha256':manifest['schema_sha256'],'verification_sha256':hashes['verification.json'],'integrity':'ok','schema_preflight':'ok','archive_allowlist':'ok','configuration_included':False,'source_device':PRODUCTION['device'],'source_inode':PRODUCTION['inode'],'auxiliary_file_sha256':{n:h for n,h in hashes.items() if n.endswith(('-wal','-shm'))}}
    require(e==expected and type(e['configuration_included']) is bool and type(e['source_device']) is int and type(e['source_inode']) is int,'qualification_binding_mismatch')
    require(manifest['commit']==PRODUCTION['commit'] and manifest['configuration_backup']=='not_included' and manifest['sha256']==expected['artifact_sha256'],'manifest_binding_mismatch')
    require(verification['bundle']==identity and verification['commit']==PRODUCTION['commit'] and verification['integrity']==verification['schema_preflight']=='ok','verification_binding_mismatch')
    for value in [e['manifest_sha256'],e['schema_sha256'],e['verification_sha256'],*e['artifact_sha256'].values(),*e['auxiliary_file_sha256'].values()]:hash_value(value)
    return e

RECEIPT_FIELDS={'format','operation_id','bundle_id','bundle_path','backup_started_at_utc','backup_completed_at_utc','qualification_sha256','manifest_sha256','database_sha256','release_sha256','verification_sha256','source','journal','final_publication_observed_utc','status'}
def read_receipt(path,expected_hash):
    require(sha(path)==hash_value(expected_hash),'producer_receipt_changed');r=read_json(path);exact(r,RECEIPT_FIELDS);require(r['format']=='sysethic-qualified-publication-v1' and r['status']=='SNAPSHOT_QUALIFIED','invalid_producer_receipt');operation(r['operation_id']);bundle_id(r['bundle_id']);return r
