"""One pinned busctl FD per authoritative owner. PID1/peer checks are inherited."""
import hashlib,os,stat,subprocess,select,time
from dataclasses import dataclass
import attestation_core as c
import manager_identity as original
from operation_budget import OperationBudget
from wire_manager import Manager as WireManager
@dataclass(frozen=True)
class Pinned:
 fd:int
 identity:tuple
 owner:int

def trusted_path(b):
 for path in ('/','/usr','/usr/bin',original.BUS):
  b.st();s=os.lstat(path);c.require(not stat.S_ISLNK(s.st_mode) and s.st_uid==s.st_gid==0 and not s.st_mode&0o022,'manager_path_trust');c.require(not any(k.startswith('system.posix_acl_') for k in os.listxattr(path,follow_symlinks=False)),'manager_path_acl')
 s=os.lstat(original.BUS);c.require(stat.S_ISREG(s.st_mode) and s.st_mode&0o111 and s.st_nlink==1,'manager_executable_type');return c.signature(s)
def executable(b):
 c.require(type(b) is OperationBudget,'manager_authoritative_budget')
 with b._mutex:return _executable(b)
def _executable(b):
 c.require(type(b) is OperationBudget,'manager_authoritative_budget');b.check();identity=trusted_path(b);record=getattr(b,'_pinned_manager',None)
 if record is not None:
  c.require(type(record) is Pinned and record.owner==id(b) and b.sig(record.fd)==record.identity==identity,'manager_cached_substitution');return record.fd
 fd=b.open(original.BUS,c.F)
 try:
  before=b.sig(fd);c.require(before==identity,'manager_open_substitution');h=hashlib.sha256()
  while True:
   b.charge('metadata',65536);raw=os.read(fd,65536)
   if not raw:break
   h.update(raw)
  c.require(h.hexdigest()==original.BUS_SHA and b.sig(fd)==before==trusted_path(b),'manager_executable_pin');b._pinned_manager=Pinned(fd,before,id(b));return fd
 except BaseException:b.close(fd);raise

def release(b):
 with b._mutex:
  record=getattr(b,'_pinned_manager',None)
  if record is not None:
   c.require(type(record) is Pinned and record.owner==id(b),'manager_cache_owner');b._pinned_manager=None;b.close(record.fd)

class Manager(WireManager):
 def __init__(self,budget):c.require(type(budget) is OperationBudget,'manager_authoritative_budget');super().__init__(budget)
 def query(self,args):
  with self.b._mutex:return self._query(args)
 def _query(self,args):
  b=self.b;b.check()
  for path in ('/run','/run/dbus','/run/dbus/system_bus_socket'):
   b.st();s=os.lstat(path);c.require(s.st_uid==0 and not stat.S_ISLNK(s.st_mode) and (stat.S_ISSOCK(s.st_mode) if path.endswith('system_bus_socket') else stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022),'system_bus_path_trust')
  fd=executable(b);b.charge('fds',4);b.peak_fds=max(b.peak_fds,b.used['fds'])
  try:p=subprocess.Popen(['/proc/self/fd/'+str(fd),'--address=unix:path=/run/dbus/system_bus_socket','--json=short','--no-pager','--auto-start=no','--timeout=2',*args],executable='/proc/self/fd/'+str(fd),pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=original.ENV,cwd='/',start_new_session=True)
  except BaseException:b._counts['fds']-=4;raise
  try:
   raw=bytearray();deadline=time.monotonic()+3
   while True:
    b.check();remaining=deadline-time.monotonic();c.require(remaining>0,'manager_timeout');ready,_,_=select.select([p.stdout],[],[],remaining);c.require(ready,'manager_timeout');b.charge('metadata',4096);part=os.read(p.stdout.fileno(),4096)
    if not part:break
    raw.extend(part);c.require(len(raw)<=16384,'manager_output')
   c.require(p.wait(timeout=max(.01,deadline-time.monotonic()))==0,'manager_query');executable(b);return c.parse(bytes(raw))
  finally:
   if p.poll() is None:p.kill();p.wait(timeout=3)
   p.stdout.close();b._counts['fds']-=4
