"""Read-only production object acquisition into a private disposable object store.
Produces review attestation, not live authorization or operation specification.
"""
import datetime as dt,hashlib,json,os,re,shutil,socket,stat,struct,sys,tempfile,time,runpy
from pathlib import Path
R3=Path('/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-metadata-r3-20261115');PIN='471ff1831b3f2ef86e3729103caad54e94f9f578fff98052f97886c6a6b7ec67';COMMIT='a9e4ed59ae91d9964e5a5d1d7f8a2c44536222cb'
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(p):
 with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def now():return dt.datetime.now(dt.timezone.utc).isoformat()
def emit(p,data):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
def canonical(data):return (json.dumps(data,sort_keys=True,separators=(',',':'))+'\n').encode()
def main():
 need(os.getuid()==os.getgid()==0 and sys.flags.isolated and sys.flags.no_site and socket.gethostname()=='racknerd-f79a40a','isolated_expected_root_required');os.umask(0o077);os.environ.clear();os.environ.update(PATH='/usr/bin:/bin',HOME='/nonexistent',LANG='C.UTF-8')
 evidence=Path(tempfile.mkdtemp(prefix='sysethic-r4-attestation-evidence-',dir='/tmp'));print('EVIDENCE_DIRECTORY='+str(evidence),flush=True);result={'started_at_utc':now(),'production_execution':'HOLD','services_started':0,'production_operations':0,'b2_requests':0};fixture=None
 try:
  p=Path('/tmp/sysethic-ma-closeout-review.py');need(sha(p)=='567b2c185d00947d5c1e8c08de62f6dac8ff162fff76dda3403e1ea2f2672a2f','audit_source_pin');audit=runpy.run_path(str(p),run_name='definitions_only');audit['tree'](R3,PIN);before=audit['fingerprint'](Path('/opt/saaoe/.git'))
  sys.path.insert(0,str(R3/'components'));import safe_git as g;import inventory_reader as r
  g.check_binary();source=r.open_directory('/opt/saaoe/.git/objects');need(os.statvfs('/tmp').f_bavail*os.statvfs('/tmp').f_frsize-128*1024*1024-8*1024*1024>=os.statvfs('/tmp').f_blocks*os.statvfs('/tmp').f_frsize//10,'temporary_copy_reserve')
  fixture=Path(tempfile.mkdtemp(prefix='sysethic-r4-object-fixture-',dir='/tmp'));repo=fixture/'repo';repo.mkdir(mode=0o700);git=repo/'.git';git.mkdir(mode=0o700);objects=git/'objects';objects.mkdir(mode=0o700);(git/'refs').mkdir(mode=0o700)
  emit(git/'config',b'[core]\nrepositoryformatversion = 0\nbare = false\nfilemode = true\n');emit(git/'HEAD',(COMMIT+'\n').encode());index=b'DIRC'+struct.pack('>II',2,0);emit(git/'index',index+hashlib.sha1(index).digest())
  state={'directories':0,'entries':0,'bytes':0,'copied_files':0,'deadline':time.monotonic()+60};proof=[]
  def copy_data(fd,name,target):
   f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd);out=None
   try:
    info=os.fstat(f);need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=128*1024*1024,'untrusted_object_file_type_or_bound');r.same(fd,name,f);digest=hashlib.sha256();size=0;out=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    while True:
     need(time.monotonic()<state['deadline'],'object_copy_deadline');part=os.read(f,65536)
     if not part:break
     state['bytes']+=len(part);size+=len(part);need(state['bytes']<=128*1024*1024,'object_store_byte_budget');digest.update(part);remaining=memoryview(part)
     while remaining:
      written=os.write(out,remaining);need(written>0,'object_copy_write');remaining=remaining[written:]
    os.fsync(out);need(r.signature(info)==r.signature(os.fstat(f))==r.signature(os.stat(name,dir_fd=fd,follow_symlinks=False)),'untrusted_object_changed');return digest.hexdigest(),size
   finally:
    os.close(f)
    if out is not None:os.close(out)
  def copy(fd,dest,depth=0):
   state['directories']+=1;need(state['directories']<=512 and depth<=2,'object_store_directory_or_depth_budget');need(time.monotonic()<state['deadline'],'object_copy_deadline');before_dir=r.signature(os.fstat(fd));names=r.names(fd);state['entries']+=len(names);need(state['entries']<=4096,'object_store_entry_budget')
   for name in names:
    s=os.stat(name,dir_fd=fd,follow_symlinks=False);need(not stat.S_ISLNK(s.st_mode),'untrusted_object_symlink')
    if depth==0:
     need(stat.S_ISDIR(s.st_mode) and (re.fullmatch('[a-f0-9]{2}',name) or name in {'pack','info'}),'object_directory_layout')
     child=os.open(name,r.FLAGS,dir_fd=fd)
     try:
      r.same(fd,name,child)
      if name=='info':need(not ({'alternates','http-alternates'}&set(r.names(child))),'alternate_store_unsupported');continue
      target=dest/name;target.mkdir(mode=0o700);copy(child,target,1)
     finally:os.close(child)
    else:
     valid=(dest.name=='pack' and re.fullmatch('pack-[a-f0-9]{40}\\.(pack|idx)',name)) or (re.fullmatch('[a-f0-9]{2}',dest.name) and re.fullmatch('[a-f0-9]{38}',name))
     if not valid:
      need(dest.name=='pack' and re.fullmatch('pack-[a-f0-9]{40}\\.(rev|bitmap|keep)',name),'object_filename_unsupported');continue
     digest,size=copy_data(fd,name,dest/name);state['copied_files']+=1;proof.append({'path':str((dest/name).relative_to(objects)),'sha256':digest,'bytes':size})
   need(names==r.names(fd) and before_dir==r.signature(os.fstat(fd)),'object_namespace_changed')
  try:copy(source,objects)
  finally:os.close(source)
  deadline=time.monotonic()+90
  with g.Repository(repo) as frozen:
   commit=frozen.obj('commit',COMMIT);records=[]
   for mode,oid,name in frozen.tree(COMMIT):
    need(time.monotonic()<deadline,'attestation_object_deadline');raw=frozen.obj('blob',oid);records.append({'path':name,'mode':mode,'git_blob_oid':oid,'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest()})
  attestation={'format':'sysethic-root-deployment-attestation-v1','deployment_path':'/opt/saaoe','deployment_commit':COMMIT,'commit_object_sha256':hashlib.sha256(commit).hexdigest(),'tree_oid':commit.split(b'\n',1)[0][5:].decode(),'records':sorted(records,key=lambda x:x['path']),'authority':'approved_root_pinned_commit_verified_object_chain','untrusted_git_metadata_authorizes_nothing':True}
  raw=canonical(attestation);emit(evidence/'deployment-attestation.json',raw);emit(evidence/'object-copy-proof.json',canonical(proof));need(audit['fingerprint'](Path('/opt/saaoe/.git'))==before,'production_git_changed');audit['tree'](R3,PIN)
  public=Path(tempfile.mkdtemp(prefix='sysethic-r4-attestation-review-',dir='/tmp'));emit(public/'deployment-attestation.json',raw);os.chown(public/'deployment-attestation.json',1000,1000,follow_symlinks=False);os.chown(public,1000,1000,follow_symlinks=False)
  result.update(status='ROOT_ATTESTATION_REVIEW_EVIDENCE_READY',authoritative_attestation_path=str(evidence/'deployment-attestation.json'),attestation_sha256=hashlib.sha256(raw).hexdigest(),review_copy=str(public/'deployment-attestation.json'),deployment_commit=COMMIT,tracked_records=len(records),tracked_bytes=sum(x['size'] for x in records),object_files_copied=state['copied_files'],object_bytes_copied=state['bytes'],production_git_unchanged=True,live_compatibility='NOT_YET_TESTED',repository_configuration_used=False)
 except BaseException as e:result.update(status='HOLD',error_type=type(e).__name__,reason=str(e) if isinstance(e,RuntimeError) else 'audit_failed_sanitized')
 finally:
  if fixture is not None:shutil.rmtree(fixture);result['disposable_object_store_removed']=not fixture.exists()
 result['completed_at_utc']=now();emit(evidence/'result.json',canonical(result));text=''.join(sha(p)+'  '+p.name+'\n' for p in sorted(evidence.iterdir()) if p.is_file());emit(evidence/'SHA256SUMS',text.encode());f=os.open(evidence,os.O_RDONLY|os.O_DIRECTORY);os.fsync(f);os.close(f);result.update(evidence_path=str(evidence),evidence_manifest_sha256=sha(evidence/'SHA256SUMS'));print(json.dumps(result,sort_keys=True));return 0 if result['status']=='ROOT_ATTESTATION_REVIEW_EVIDENCE_READY' else 1
if __name__=='__main__':raise SystemExit(main())
