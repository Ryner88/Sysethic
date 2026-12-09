"""Exclusive engineering staging only. Never executes candidate code or units."""
import os,sys,stat,pathlib,hashlib,json,time,ctypes
SOURCE=pathlib.Path('/home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/candidate-journal-age-r3')
PARENT=pathlib.Path('/usr/local/lib/saaoe/manual-qualification')
NAME='coordinated-workflow-gate-readiness-r3-20261209'
PIN='8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58'
PYTHON_PIN='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
EXPECTED_COUNT=415
ROOT_UID=ROOT_GID=0
SOURCE_UID=SOURCE_GID=1000
SOURCE_ROOT_MODE=0o775  # measured untrusted workspace metadata; never a trust authority
PRESERVE={
'/usr/local/lib/saaoe/saaoe_recovery.py':'78af78eaadbbe22fbb57d106c69492af66b3026b588c7913e30ba3306b001ae7',
'/usr/local/lib/saaoe/saaoe_offhost.py':'bfb291db766af78ac84295cf5cb09f795d13468658c2eef230da52db26fb961a',
'/usr/local/lib/saaoe/manual-qualification/fresh-spec-v3-20261114/candidate/sysethic_transport.py':'7663b873500178a995385812151d05b41b330c86912c956dd43946480ad98697',
'/var/lib/saaoe-helper-rollbacks/coordinated-authorizations-v3/133fedbee82d3ddfa7d4e7bd50339ebe.json':'6cfc5528892ce5f62ff29ae6276615b46a29c1c7b1168e8ea50f14d42b0a3c4f'}
D=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
F=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
MAX_BYTES=64*1024*1024
MAX_READ=160*1024*1024
MAX_VISITS=65536
START=time.monotonic()
READ_BYTES=VISITS=0
PHASE='PRECHECK'

def need(ok,reason):
 if not ok:raise RuntimeError(reason)
def check():need(time.monotonic()-START<=240,'staging_deadline_exceeded')
def visit():
 global VISITS
 check();VISITS+=1;need(VISITS<=MAX_VISITS,'staging_traversal_budget')
def sig(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def ident(s):return s.st_dev,s.st_ino
def mount(fd):
 global READ_BYTES
 with open('/proc/self/fdinfo/'+str(fd),'rb') as stream:raw=stream.read(4097)
 READ_BYTES+=len(raw);need(len(raw)<=4096 and READ_BYTES<=MAX_READ,'staging_metadata_read_budget')
 values=[v.split(':',1)[1].strip() for v in raw.decode().splitlines() if v.startswith('mnt_id:')]
 need(len(values)==1,'mount_identity_missing');return values[0]
def private(fd,uid,gid,mode):
 s=os.fstat(fd);need(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(uid,gid,mode),'directory_metadata')
def same(parent,name,fd):
 visit();s=os.stat(name,dir_fd=parent,follow_symlinks=False);need(stat.S_ISDIR(s.st_mode) and ident(s)==ident(os.fstat(fd)) and s.st_dev==os.fstat(parent).st_dev and mount(parent)==mount(fd),'directory_substitution_or_mount')
def walk(path,trusted=False):
 need(path.is_absolute() and '..' not in path.parts,'absolute_fixed_path');fd=os.open('/',D)
 try:
  for part in path.parts[1:]:
   visit();child=os.open(part,D,dir_fd=fd)
   try:
    same(fd,part,child)
    if trusted:
     s=os.fstat(child);need(s.st_uid==ROOT_UID and s.st_gid==ROOT_GID and not stat.S_IMODE(s.st_mode)&0o022,'untrusted_parent_chain')
   except BaseException:os.close(child);raise
   os.close(fd);fd=child
  return fd
 except BaseException:os.close(fd);raise

def parts(name):
 values=name.split('/');need(isinstance(name,str) and len(values)<=16 and len(name)<=4096 and all(v not in ('','.','..') and len(os.fsencode(v))<=255 for v in values),'relative_component_path');return values

def read(root,name,limit,uid,gid,mode):
 global READ_BYTES
 parent=os.dup(root)
 try:
  values=parts(name)
  for part in values[:-1]:
   visit();child=os.open(part,D,dir_fd=parent)
   try:same(parent,part,child);private(child,uid,gid,0o700)
   except BaseException:os.close(child);raise
   os.close(parent);parent=child
  visit();fd=os.open(values[-1],F,dir_fd=parent)
  try:
   before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode),before.st_nlink)==(uid,gid,mode,1) and before.st_size<=limit and before.st_dev==os.fstat(parent).st_dev and mount(fd)==mount(parent),'file_metadata')
   raw=bytearray()
   while len(raw)<=limit:
    check();block=os.read(fd,min(65536,limit+1-len(raw)))
    if not block:break
    READ_BYTES+=len(block);need(READ_BYTES<=MAX_READ,'staging_read_budget');raw.extend(block)
   need(len(raw)==before.st_size and sig(before)==sig(os.fstat(fd))==sig(os.stat(values[-1],dir_fd=parent,follow_symlinks=False)),'file_changed');return bytes(raw)
  finally:os.close(fd)
 finally:os.close(parent)

def namespace(root,uid,gid,root_mode=0o700):
 files=set();entries=[0]
 def scan(fd,prefix,depth):
  need(depth<=16,'namespace_depth');private(fd,uid,gid,root_mode if depth==0 else 0o700)
  with os.scandir(fd) as it:
   for entry in it:
    visit();entries[0]+=1;need(entries[0]<=4096,'namespace_entry_budget');s=entry.stat(follow_symlinks=False);name=prefix+entry.name
    if stat.S_ISDIR(s.st_mode):
     child=os.open(entry.name,D,dir_fd=fd)
     try:same(fd,entry.name,child);scan(child,name+'/',depth+1)
     finally:os.close(child)
    else:need(stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink)==(uid,gid,0o600,1),'namespace_file_metadata');files.add(name)
 scan(root,'',0);return files

def collect():
 fd=walk(SOURCE)
 try:
  private(fd,SOURCE_UID,SOURCE_GID,SOURCE_ROOT_MODE);raw=read(fd,'SHA256SUMS',1024*1024,SOURCE_UID,SOURCE_GID,0o600);need(hashlib.sha256(raw).hexdigest()==PIN,'source_manifest_identity');data={'SHA256SUMS':raw};total=len(raw)
  for line in raw.decode().splitlines():
   digest,name=line.split('  ',1);parts(name);need(len(digest)==64 and all(v in '0123456789abcdef' for v in digest) and name not in data and len(data)<=2048,'manifest_entry');value=read(fd,name,8*1024*1024,SOURCE_UID,SOURCE_GID,0o600);need(hashlib.sha256(value).hexdigest()==digest,'source_component_hash');data[name]=value;total+=len(value);need(total<=MAX_BYTES,'source_total_budget')
  need(len(data)==EXPECTED_COUNT+1 and namespace(fd,SOURCE_UID,SOURCE_GID,root_mode=SOURCE_ROOT_MODE)==set(data),'source_namespace')
  return data
 finally:os.close(fd)

def preserved():
 result={}
 for name,pin in PRESERVE.items():
  p=pathlib.Path(name);fd=walk(p.parent,trusted=True)
  try:
   info=os.stat(p.name,dir_fd=fd,follow_symlinks=False);need(stat.S_ISREG(info.st_mode) and not stat.S_IMODE(info.st_mode)&0o022,'protected_file_metadata');raw=read(fd,p.name,16*1024*1024,ROOT_UID,ROOT_GID,stat.S_IMODE(info.st_mode));digest=hashlib.sha256(raw).hexdigest();need(digest==pin,'protected_file_hash');result[name]=digest
  finally:os.close(fd)
 return result

def new_directory(parent,name):
 os.mkdir(name,0o700,dir_fd=parent);created=os.stat(name,dir_fd=parent,follow_symlinks=False)
 need(stat.S_ISDIR(created.st_mode) and (created.st_uid,created.st_gid,stat.S_IMODE(created.st_mode))==(ROOT_UID,ROOT_GID,0o700),'created_directory_metadata')
 fd=os.open(name,D,dir_fd=parent)
 try:need(ident(created)==ident(os.fstat(fd)),'created_directory_replaced');same(parent,name,fd);private(fd,ROOT_UID,ROOT_GID,0o700);return fd
 except BaseException:os.close(fd);raise

def capacity(parent,data):
 v=os.fstatvfs(parent);need(v.f_frsize>0,'filesystem_fragment_size')
 available=v.f_bavail*v.f_frsize;reserve=(v.f_blocks*v.f_frsize+9)//10
 allocation=sum(((len(raw)+v.f_frsize-1)//v.f_frsize)*v.f_frsize for raw in data.values())+8*1024*1024
 need(available>=reserve+allocation,'staging_capacity_reserve');return {'available_bytes':available,'reserve_bytes':reserve,'maximum_estimated_staging_allocation':allocation}

def no_replace(parent,source,destination):
 call=getattr(ctypes.CDLL(None,use_errno=True),'renameat2',None);need(call is not None,'rename_noreplace_unavailable');call.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];call.restype=ctypes.c_int
 if call(parent,os.fsencode(source),parent,os.fsencode(destination),1):
  code=ctypes.get_errno()
  if code==17:raise FileExistsError('staging_destination_occupied')
  raise RuntimeError('staging_rename_error_'+str(code))

def stage():
 global PHASE
 need(os.geteuid()==ROOT_UID and os.getegid()==ROOT_GID,'root_required');need('/' not in NAME and NAME not in ('','.','..'),'fixed_stage_name');check();parent=walk(PARENT,trusted=True);pending=None;created=set();pending_name='.'+NAME+'.pending'
 try:
  for name in (NAME,pending_name):
   try:os.stat(name,dir_fd=parent,follow_symlinks=False)
   except FileNotFoundError:pass
   else:raise RuntimeError('existing_staging_stop_no_overwrite')
  before=preserved();data=collect();space=capacity(parent,data);PHASE='CREATE_ENGINEERING_PENDING';pending=new_directory(parent,pending_name);os.fsync(pending);os.fsync(parent)
  for name,raw in sorted(data.items()):
   check();current=os.dup(pending);prefix=[]
   try:
    values=parts(name)
    for part in values[:-1]:
     prefix.append(part);key='/'.join(prefix)
     if key not in created:child=new_directory(current,part);created.add(key)
     else:child=os.open(part,D,dir_fd=current)
     try:same(current,part,child);private(child,ROOT_UID,ROOT_GID,0o700)
     except BaseException:os.close(child);raise
     os.close(current);current=child
    fd=os.open(values[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=current)
    try:
     remaining=memoryview(raw)
     while remaining:
      check();written=os.write(fd,remaining);need(written>0,'staging_short_write');remaining=remaining[written:]
     os.fsync(fd)
    finally:os.close(fd)
    os.fsync(current)
   finally:os.close(current)
  PHASE='VERIFY_ENGINEERING_PENDING';need(namespace(pending,ROOT_UID,ROOT_GID)==set(data),'staging_namespace')
  for name,raw in data.items():need(read(pending,name,8*1024*1024,ROOT_UID,ROOT_GID,0o600)==raw,'staged_content_hash')
  # Sync child-directory entries bottom-up, then their parent publication.
  for name in sorted(created,key=lambda n:n.count('/'),reverse=True):
   fd=os.dup(pending)
   try:
    for part in parts(name):
     child=os.open(part,D,dir_fd=fd)
     try:same(fd,part,child);private(child,ROOT_UID,ROOT_GID,0o700)
     except BaseException:os.close(child);raise
     os.close(fd);fd=child
    os.fsync(fd)
   finally:os.close(fd)
  os.fsync(pending);need(preserved()==before,'protected_artifacts_changed');same(parent,pending_name,pending);other=walk(PARENT,trusted=True)
  try:need(ident(os.fstat(other))==ident(os.fstat(parent)) and mount(other)==mount(parent),'staging_parent_replaced')
  finally:os.close(other)
  check();PHASE='PUBLISH_ENGINEERING_ONLY';no_replace(parent,pending_name,NAME);os.fsync(parent);same(parent,NAME,pending);private(pending,ROOT_UID,ROOT_GID,0o700);check()
  need(namespace(pending,ROOT_UID,ROOT_GID)==set(data),'published_namespace')
  for name,raw in data.items():need(read(pending,name,8*1024*1024,ROOT_UID,ROOT_GID,0o600)==raw,'published_content_hash')
  need(preserved()==before,'protected_artifacts_changed');other=walk(PARENT,trusted=True)
  try:need(ident(os.fstat(other))==ident(os.fstat(parent)) and mount(other)==mount(parent),'published_parent_replaced')
  finally:os.close(other)
  check()
  PHASE='ROOT_ENGINEERING_STAGING_VERIFIED'
  return {'status':PHASE,'path':str(PARENT/NAME),'candidate_manifest':PIN,'component_files':EXPECTED_COUNT,'total_files':len(data),'root_staging_authenticated':True,'permissions':'root:root directories0700 files0600 no_symlinks','durable_no_replace_publication':True,'protected_artifacts_unchanged':True,'candidate_executed':False,'runtime_installed':False,'atomic_consistency':False,'capacity_precheck':space}
 finally:
  if pending is not None:os.close(pending)
  os.close(parent)

def main():
 need(len(sys.argv)==1,'no_arguments_supported');need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated_system_python_required');need(all(not os.environ.get(k) for k in ('PYTHONPATH','PYTHONHOME','LD_PRELOAD','LD_LIBRARY_PATH')),'untrusted_execution_environment')
 fd=walk(pathlib.Path('/usr/bin'),trusted=True)
 try:need(hashlib.sha256(read(fd,'python3.12',16*1024*1024,0,0,0o755)).hexdigest()==PYTHON_PIN,'trusted_python_identity')
 finally:os.close(fd)
 return stage()
if __name__=='__main__':
 try:result=main()
 except BaseException as error:result={'status':'HOLD_STAGING_NOT_ACCEPTED','phase':PHASE,'root_staging_authenticated':False,'reason':str(error) if isinstance(error,(RuntimeError,FileExistsError)) else type(error).__name__,'automatic_retry_authorized':False,'partial_engineering_state_retained':PHASE!='PRECHECK'}
 result.update(production_operations=0,services_started=0,tests_executed=0,b2_requests=0,production_attestation_created=False,production_authorization_created=False,gate_1='HOLD',gate_2='HOLD');print(json.dumps(result,sort_keys=True));sys.exit(0 if result['root_staging_authenticated'] else 1)
