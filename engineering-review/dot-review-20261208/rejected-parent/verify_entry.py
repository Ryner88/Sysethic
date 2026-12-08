"""Unprivileged isolated local verification only; no application imports."""
import os,sys,stat,json,hashlib,ctypes,gzip,types,re
from pathlib import Path
UNIT='saaoe-qualification-verify.service'
VIEW='/run/saaoe-qualification-verify-v1'
PYTHON='/usr/bin/python3.12'
PYTHON_SHA='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
HELPER='/usr/local/lib/saaoe/saaoe_recovery.py'
HELPER_SHA='78af78eaadbbe22fbb57d106c69492af66b3026b588c7913e30ba3306b001ae7'
def require(v,code):
 if not v:raise RuntimeError(code)
def trusted(path,maximum,*,credential=False):
 path=Path(path);parent=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  for part in path.parts[1:-1]:
   child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent);i=os.fstat(child);require(i.st_uid in ({0,996} if credential else {0}) and not i.st_mode&0o022,'verify_trusted_parent');os.close(parent);parent=child
  fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
  try:
   i=os.fstat(fd);require(stat.S_ISREG(i.st_mode) and i.st_uid in ({0,996} if credential else {0}) and not i.st_mode&0o022 and i.st_nlink==1 and i.st_size<=maximum,'verify_trusted_file')
   if credential:require(not i.st_mode&0o222 and os.fstatvfs(fd).f_flag&os.ST_RDONLY,'verify_credential_readonly')
   raw=os.read(fd,maximum+1);sig=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_mtime_ns,s.st_ctime_ns);require(len(raw)==i.st_size and sig(i)==sig(os.fstat(fd))==sig(os.stat(path.name,dir_fd=parent,follow_symlinks=False)),'verify_source_substitution');return raw
  finally:os.close(fd)
 finally:os.close(parent)
def run():
 require(sys.argv[1:]==['verify'] and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and sys.executable==PYTHON and (os.geteuid(),os.getegid())==(996,987) and os.getgroups() in ([],[987]),'verify_process_identity');require(not any(k.startswith('LD_') or k in {'PYTHONPATH','PYTHONHOME','BASH_ENV','ENV'} for k in os.environ),'verify_environment');os.environ.clear();os.environ.update(PATH='/usr/bin:/bin',HOME='/nonexistent',LANG='C',PYTHONDONTWRITEBYTECODE='1');lib=ctypes.CDLL(None,use_errno=True);require(lib.prctl(4,0,0,0,0)==0 and lib.prctl(3,0,0,0,0)==0 and lib.prctl(39,0,0,0,0)==1,'verify_privilege_boundary')
 with open('/proc/sys/kernel/yama/ptrace_scope','rb') as f:require(f.read(17).strip() in {b'1',b'2',b'3'},'verify_ptrace_policy')
 require(hashlib.sha256(trusted(PYTHON,16*1024*1024)).hexdigest()==PYTHON_SHA,'verify_python_pin');expected=json.loads(trusted('/run/credentials/'+UNIT+'/expectation.json',65536));require(set(expected)=={'bundle','commit','artifact_sha256','maximum_uncompressed_tar_bytes'} and re.fullmatch('[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}',expected['bundle']) and type(expected['maximum_uncompressed_tar_bytes']) is int and 0<expected['maximum_uncompressed_tar_bytes']<=32*1024*1024,'verify_expectation')
 bundle=Path(VIEW)/expected['bundle'];directory=os.open(bundle,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  require(os.fstatvfs(directory).f_flag&os.ST_RDONLY,'verify_input_not_readonly');names=set(expected['artifact_sha256']);require({'database.sqlite3','release.tar.gz','manifest.json','verification.json'}<=names and names<={'database.sqlite3','release.tar.gz','manifest.json','verification.json','database.sqlite3-wal','database.sqlite3-shm'} and set(os.listdir(directory))==names,'verify_input_inventory')
  for name,pin in expected['artifact_sha256'].items():
   require(type(pin) is str and re.fullmatch('[a-f0-9]{64}',pin),'verify_artifact_digest');fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
   try:
    before=os.fstat(fd);require(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid)==(996,987) and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1 and before.st_size<=64*1024*1024,'verify_artifact_metadata');h=hashlib.sha256();remaining=before.st_size
    while remaining:
     raw=os.read(fd,min(65536,remaining));require(bool(raw),'verify_artifact_truncated');h.update(raw);remaining-=len(raw)
    sig=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_uid,st.st_gid,st.st_mtime_ns,st.st_ctime_ns,st.st_nlink);require(h.hexdigest()==pin and sig(before)==sig(os.fstat(fd))==sig(os.stat(name,dir_fd=directory,follow_symlinks=False)),'verify_artifact_substitution')
   finally:os.close(fd)
 finally:os.close(directory)
 # Bounded decompression before the pinned parser. The readonly private input
 # cannot be changed between this check and the supported helper verification.
 total=0;limit=expected['maximum_uncompressed_tar_bytes']
 with gzip.open(bundle/'release.tar.gz','rb') as stream:
  while True:
   raw=stream.read(min(65536,limit-total+1));total+=len(raw);require(total<=limit,'verify_archive_expansion_limit')
   if not raw:break
 source=trusted(HELPER,65536);require(hashlib.sha256(source).hexdigest()==HELPER_SHA,'verify_helper_pin');helper=types.ModuleType('trusted_local_verify');helper.__file__=HELPER;exec(compile(source,HELPER,'exec'),helper.__dict__);result=helper.verify(bundle);require(result['bundle']==expected['bundle'] and result['commit']==expected['commit'],'verify_result_binding');return result
if __name__=='__main__':
 try:print(json.dumps(run(),sort_keys=True))
 except BaseException as error:print(json.dumps({'status':'HOLD','error_type':type(error).__name__,'automatic_retry_authorized':False}));raise SystemExit(1)
