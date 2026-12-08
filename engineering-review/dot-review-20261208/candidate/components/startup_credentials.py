"""Authenticate PID1 read-only code credentials; never import application paths."""
import os,stat,hashlib,sys,types,importlib.abc,importlib.util
UNIT='saaoe-qualification-capture.service'
BROKER='saaoe-qualification-broker.service'
CREDENTIALS='/run/credentials/'+UNIT
MAX_CODE=131072
MAX_TOTAL=768*1024
class Reject(RuntimeError):pass
def require(value,code):
 if not value:raise Reject(code)
def signature(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
def open_directory(unit=UNIT):
 require(unit in {UNIT,BROKER},'credential_unit_allowlist')
 fds=[]
 try:
  fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);fds.append(fd)
  for index,part in enumerate(('run','credentials',unit)):
   child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd);fds.append(child);st=os.fstat(child);entry=os.stat(part,dir_fd=fd,follow_symlinks=False)
   require(signature(st)==signature(entry) and st.st_uid in ({0,os.geteuid()} if index==2 else {0}) and not st.st_mode&0o022,'credential_directory_trust');require(not any(x.startswith('system.posix_acl_') for x in os.listxattr(child)),'credential_directory_acl');fd=child
  require(os.fstatvfs(fd).f_flag&os.ST_RDONLY,'credential_mount_not_readonly');return os.dup(fd)
 finally:
  for fd in reversed(fds):os.close(fd)
def read(fd,name,limit):
 require(type(name) is str and '/' not in name and name not in {'','.','..'} and 0<limit<=MAX_CODE,'credential_leaf_or_limit');f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
 try:
  before=os.fstat(f);require(stat.S_ISREG(before.st_mode) and before.st_uid in {0,os.geteuid()} and not before.st_mode&0o222 and before.st_nlink==1 and before.st_size<=limit,'credential_file_trust');require(os.fstatvfs(f).f_flag&os.ST_RDONLY,'credential_file_mount');raw=os.read(f,limit+1)
  require(len(raw)==before.st_size and signature(before)==signature(os.fstat(f))==signature(os.stat(name,dir_fd=fd,follow_symlinks=False)),'credential_mutated');return raw
 finally:os.close(f)

class Finder(importlib.abc.MetaPathFinder,importlib.abc.Loader):
 def __init__(self,sources,unit):self.sources=types.MappingProxyType(dict(sources));self.root='/run/credentials/'+unit
 def find_spec(self,fullname,path=None,target=None):
  if fullname+'.py' in self.sources:return importlib.util.spec_from_loader(fullname,self,origin=self.root+'/'+fullname+'.py')
  return None
 def create_module(self,spec):return None
 def exec_module(self,module):
  name=module.__name__+'.py';require(name in self.sources,'credential_module_not_allowlisted');module.__file__=self.root+'/'+name;exec(compile(self.sources[name],module.__file__,'exec'),module.__dict__)

def authenticate(pins,*,unit=UNIT):
 require(unit in {UNIT,BROKER},'credential_unit_allowlist')
 require(type(pins) is dict and 0<len(pins)<=64 and all(type(n) is str and '/' not in n and n.endswith(('.py','.json')) and type(h) is str and len(h)==64 and all(c in '0123456789abcdef' for c in h) for n,h in pins.items()),'credential_pin_map')
 fd=open_directory(unit);sources={};total=0
 try:
  names=os.listdir(fd);require(len(names)<=68 and set(names)==set(pins)|{'entry.py','launch.json'},'credential_inventory')
  for name,pin in pins.items():
   raw=read(fd,name,MAX_CODE);total+=len(raw);require(total<=MAX_TOTAL,'credential_total_budget');require(hashlib.sha256(raw).hexdigest()==pin,'credential_code_hash');sources[name]=raw
  launch=read(fd,'launch.json',16384);total+=len(launch);require(total<=MAX_TOTAL,'credential_total_budget')
 finally:os.close(fd)
 return sources,launch,{'metadata':2*total+256*1024,'directories':32,'fds_peak':8}

def install(sources,*,unit=UNIT):
 require(unit in {UNIT,BROKER},'credential_unit_allowlist')
 require(all(name[:-3] not in sys.modules for name in sources if name.endswith('.py')),'credential_module_preloaded')
 finder=Finder(sources,unit);sys.meta_path.insert(0,finder);return finder
