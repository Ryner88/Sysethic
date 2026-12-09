"""Independent bounded read-only exact R3 engineering storage authentication."""
import os,sys,stat,pathlib,hashlib,json,time
TARGET=pathlib.Path('/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r3-20261209')
PIN='8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58'
ROOT_UID=ROOT_GID=0
D=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
F=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
MAX_READ=160*1024*1024
MAX_VISITS=65536
READ_BYTES=VISITS=0
START=time.monotonic()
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

def inspect():
 check();root=walk(TARGET,trusted=True)
 try:
  private(root,ROOT_UID,ROOT_GID,0o700)
  raw=read(root,'SHA256SUMS',1024*1024,ROOT_UID,ROOT_GID,0o600)
  need(hashlib.sha256(raw).hexdigest()==PIN,'candidate_manifest_mismatch')
  expected={};total=0
  for line in raw.decode().splitlines():
   check();digest,name=line.split('  ',1);parts(name)
   need(len(digest)==64 and all(x in '0123456789abcdef' for x in digest) and name not in expected and name!='SHA256SUMS' and len(expected)<2048,'manifest_entry')
   value=read(root,name,8*1024*1024,ROOT_UID,ROOT_GID,0o600)
   need(hashlib.sha256(value).hexdigest()==digest,'component_hash')
   expected[name]=digest;total+=len(value);need(total<=64*1024*1024,'total_component_bytes')
  need(len(expected)==415,'component_count')
  names=set(expected)|{'SHA256SUMS'}
  need(namespace(root,ROOT_UID,ROOT_GID)==names,'namespace_mismatch')
  # Second bounded read pass; no metadata fsync, chmod or repair is performed.
  need(read(root,'SHA256SUMS',1024*1024,ROOT_UID,ROOT_GID,0o600)==raw,'manifest_changed')
  for name,digest in expected.items():
   need(hashlib.sha256(read(root,name,8*1024*1024,ROOT_UID,ROOT_GID,0o600)).hexdigest()==digest,'component_recheck_hash')
  need(namespace(root,ROOT_UID,ROOT_GID)==names,'namespace_recheck_mismatch')
  other=walk(TARGET,trusted=True)
  try:need(ident(os.fstat(other))==ident(os.fstat(root)) and mount(other)==mount(root),'staging_root_replaced')
  finally:os.close(other)
  private(root,ROOT_UID,ROOT_GID,0o700);check()
  return {'status':'EXACT_R3_ENGINEERING_STORAGE_AUTHENTICATED','path':str(TARGET),'candidate_manifest':PIN,'component_files':415,'total_files':416,'component_bytes':total,'root_staging_authenticated':True,'read_passes':2,'atomic_consistency':False,'read_bytes':READ_BYTES,'visits':VISITS,'reviewer_controlled_root_execution':False,'gate_1':'HOLD','gate_2':'HOLD'}
 finally:os.close(root)

def main():
 need(len(sys.argv)==1,'no_arguments_supported')
 need(os.geteuid()==os.getegid()==0,'root_read_only_authentication_required')
 need(sys.executable=='/usr/bin/python3.12' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated_pinned_interpreter_required')
 need(not any(k.startswith('LD_') or k in {'PYTHONPATH','PYTHONHOME'} for k in os.environ),'untrusted_environment')
 return inspect()
if __name__=='__main__':
 try:result=main();code=0
 except BaseException as error:result={'status':'HOLD','path':str(TARGET),'candidate_manifest':PIN,'root_staging_authenticated':False,'reason':str(error) if isinstance(error,RuntimeError) else type(error).__name__,'automatic_retry_authorized':False};code=1
 result.update(writes=0,services_started=0,production_operations=0,b2_requests=0,candidate_executed=False,gate_1='HOLD',gate_2='HOLD')
 print(json.dumps(result,sort_keys=True));sys.exit(code)
