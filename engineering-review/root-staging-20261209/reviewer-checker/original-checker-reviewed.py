"""Read-only fixed-path root-staging authentication. No staged code execution."""
import os,stat,pathlib,hashlib,json,re
PIN='8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58'
PATHS=('/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r2-20261203','/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r3-20261209')
D=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
F=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
def need(ok,reason):
 if not ok:raise RuntimeError(reason)
def signature(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def open_dir(path):
 fd=os.open('/',D)
 try:
  for part in pathlib.Path(path).parts[1:]:
   child=os.open(part,D,dir_fd=fd);os.close(fd);fd=child;s=os.fstat(fd);need(s.st_uid==s.st_gid==0 and not stat.S_IMODE(s.st_mode)&0o022,'untrusted_directory_chain')
  need(stat.S_IMODE(os.fstat(fd).st_mode)==0o700,'staging_directory_mode');return fd
 except BaseException:os.close(fd);raise
def read(root,name,limit):
 parts=name.split('/');need(len(parts)<=16 and all(x not in ('','.','..') for x in parts) and not name.startswith('/'),'manifest_path');parent=os.dup(root)
 try:
  for part in parts[:-1]:
   child=os.open(part,D,dir_fd=parent);os.close(parent);parent=child;s=os.fstat(parent);need((s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(0,0,0o700),'component_directory_metadata')
  fd=os.open(parts[-1],F,dir_fd=parent)
  try:
   before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode),before.st_nlink)==(0,0,0o600,1) and before.st_size<=limit,'component_file_metadata');raw=bytearray()
   while len(raw)<=limit:
    chunk=os.read(fd,min(65536,limit+1-len(raw)))
    if not chunk:break
    raw.extend(chunk)
   need(len(raw)==before.st_size and signature(before)==signature(os.fstat(fd))==signature(os.stat(parts[-1],dir_fd=parent,follow_symlinks=False)),'component_changed');return bytes(raw)
  finally:os.close(fd)
 finally:os.close(parent)
def inspect(path):
 fd=open_dir(path)
 try:
  manifest=read(fd,'SHA256SUMS',1024*1024);pin=hashlib.sha256(manifest).hexdigest();need(pin==PIN,'candidate_manifest_mismatch');expected=set();total=0
  for line in manifest.decode().splitlines():
   digest,name=line.split('  ',1);need(re.fullmatch('[a-f0-9]{64}',digest) and name not in expected and len(expected)<2048,'manifest_entry');raw=read(fd,name,8*1024*1024);need(hashlib.sha256(raw).hexdigest()==digest,'component_hash');expected.add(name);total+=len(raw);need(total<=64*1024*1024,'total_bytes')
  seen=set();visits=[0];device=os.fstat(fd).st_dev
  def scan(root,prefix,depth):
   need(depth<=16,'namespace_depth')
   with os.scandir(root) as entries:
    for entry in entries:
     visits[0]+=1;need(visits[0]<=4096,'namespace_entries');info=entry.stat(follow_symlinks=False);name=prefix+entry.name;need(info.st_dev==device and info.st_uid==info.st_gid==0,'namespace_owner_or_device')
     if stat.S_ISDIR(info.st_mode):
      need(stat.S_IMODE(info.st_mode)==0o700,'namespace_directory_mode');child=os.open(entry.name,D,dir_fd=root)
      try:need((os.fstat(child).st_dev,os.fstat(child).st_ino)==(info.st_dev,info.st_ino),'directory_changed');scan(child,name+'/',depth+1)
      finally:os.close(child)
     else:need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1,'namespace_file_type');seen.add(name)
  scan(fd,'',0);need(seen==expected|{'SHA256SUMS'},'namespace_mismatch');other=open_dir(path)
  try:need((os.fstat(other).st_dev,os.fstat(other).st_ino)==(os.fstat(fd).st_dev,os.fstat(fd).st_ino),'staging_root_replaced')
  finally:os.close(other)
  return {'path':path,'status':'ROOT_STAGING_HASHES_AND_PERMISSIONS_VERIFIED','candidate_manifest':pin,'files':len(expected),'bytes':total,'atomic_consistency':False}
 finally:os.close(fd)
rows=[]
try:
 need(os.geteuid()==os.getegid()==0,'root_read_only_authentication_required')
 for path in PATHS:
  try:rows.append(inspect(path))
  except FileNotFoundError:rows.append({'path':path,'status':'ABSENT_OR_INCOMPLETE_NO_PROVISIONING'})
  except BaseException as e:rows.append({'path':path,'status':'HOLD','reason':str(e) if isinstance(e,RuntimeError) else type(e).__name__})
 result={'status':'READ_ONLY_STAGING_CHECK_COMPLETE','staging':rows,'root_staging_authenticated':any(x['status']=='ROOT_STAGING_HASHES_AND_PERMISSIONS_VERIFIED' for x in rows),'candidate_manifest':PIN}
except BaseException as e:result={'status':'HOLD','reason':str(e) if isinstance(e,RuntimeError) else type(e).__name__}
result.update(writes=0,tests_executed=0,services_started=0,production_operations=0,b2_requests=0,gate_1='HOLD',gate_2='HOLD');print(json.dumps(result,sort_keys=True))
