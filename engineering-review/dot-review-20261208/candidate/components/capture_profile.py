"""Review-only fixed capture policy; no unit creation or launcher side effects."""
import re,os,sys,stat,hashlib,time
from operation_budget import OperationBudget
import privileged_dispatcher as legacy
import attestation_core as c
ROOT='/var/lib/saaoe-backups'
def properties(operation,*,budget=None):
 c.require(type(operation) is str and re.fullmatch('[a-f0-9]{32}',operation),'profile_operation');timeout='240'
 if budget is not None:
  c.require(type(budget) is OperationBudget and budget.operation_id==operation,'profile_budget_binding');budget.check()
  # Reserve the same 30-second startup/control allowance used by the rehearsal.
  # Runtime acceptance independently checks the actual absolute kernel deadline.
  remaining_us=(budget.deadline_ns-time.monotonic_ns()-30*1000000000)//1000
  c.require(0<remaining_us<=240000000,'profile_insufficient_launch_budget');timeout=str(remaining_us)+'us'
 return {'Type':'oneshot','NotifyAccess':'none','User':'saaoe','Group':'saaoe','UMask':'0077','WorkingDirectory':'/','NoNewPrivileges':'yes','CapabilityBoundingSet':'','AmbientCapabilities':'','PrivateTmp':'yes','PrivateDevices':'yes','PrivateNetwork':'yes','ProtectSystem':'strict','ProtectHome':'yes','ProtectKernelTunables':'yes','ProtectKernelModules':'yes','ProtectControlGroups':'yes','RestrictAddressFamilies':'AF_UNIX','Restart':'no','TimeoutStartSec':timeout,'TimeoutStopSec':'10','KillMode':'control-group','SendSIGKILL':'yes','LimitNOFILE':'64','MemoryMax':'128M','TasksMax':'64','InaccessiblePaths':'/opt/saaoe/.env /var/lib/saaoe-offhost','NoExecPaths':'/opt/saaoe /var/lib/saaoe-backups','ReadWritePaths':ROOT+'/.qualification-'+operation+'/capture','Environment':'PATH=/usr/bin:/bin HOME=/nonexistent LANG=C PYTHONDONTWRITEBYTECODE=1'}

def verify(manager,owner,path,operation,*,budget):
 c.require(type(budget) is OperationBudget and budget.operation_id==operation,'profile_budget_binding');budget.check();p=properties(operation);si='org.freedesktop.systemd1.Service'
 for name,value in {'NoNewPrivileges':True,'PrivateTmp':True,'PrivateDevices':True,'PrivateNetwork':True,'ProtectKernelTunables':True,'ProtectKernelModules':True,'ProtectControlGroups':True,'SendSIGKILL':True}.items():c.require(manager.prop(owner,path,si,name,'b') is value,'capture_profile_'+name)
 for name,value in {'ProtectSystem':'strict','ProtectHome':'yes','WorkingDirectory':'/','Restart':'no','KillMode':'control-group','Type':'oneshot','NotifyAccess':'none'}.items():c.require(manager.prop(owner,path,si,name,'s')==value,'capture_profile_'+name)
 for name,value in {'CapabilityBoundingSet':0,'AmbientCapabilities':0,'LimitNOFILE':64,'LimitNOFILESoft':64,'MemoryMax':128*1024*1024,'TasksMax':64,'TimeoutStopUSec':10*1000000}.items():c.require(manager.prop(owner,path,si,name,'t')==value,'capture_profile_'+name)
 timeout=manager.prop(owner,path,si,'TimeoutStartUSec','t');began=manager.prop(owner,path,si,'ExecMainStartTimestampMonotonic','t')
 c.require(type(timeout) is int and 0<timeout<=240000000 and type(began) is int and 0<began<=time.monotonic_ns()//1000,'capture_profile_deadline_values')
 c.require(began+timeout+10000000<=budget.deadline_ns//1000,'capture_profile_absolute_deadline')
 c.require(manager.prop(owner,path,si,'ReadWritePaths','as')==[p['ReadWritePaths']],'capture_profile_write_paths')
 c.require(manager.prop(owner,path,si,'UMask','u')==0o77,'capture_profile_umask')

 c.require(set(manager.prop(owner,path,si,'InaccessiblePaths','as'))=={'/opt/saaoe/.env','/var/lib/saaoe-offhost'},'capture_profile_credentials_hidden')
 c.require(set(manager.prop(owner,path,si,'NoExecPaths','as'))=={'/opt/saaoe','/var/lib/saaoe-backups'},'capture_profile_no_exec')
 families=manager.query(['get-property',owner,path,si,'RestrictAddressFamilies'])
 c.require(families=={'type':'(bas)','data':[True,['AF_UNIX']]} and type(families['data'][0]) is bool,'capture_profile_address_families')

def verify_runtime_image(budget):
 c.require(sys.flags.isolated and sys.flags.no_site and sys.executable==legacy.PYTHON,'capture_runtime_isolation')
 for path in ('/','/usr','/usr/bin',legacy.PYTHON):
  budget.st();st=os.lstat(path);c.require(not stat.S_ISLNK(st.st_mode) and (st.st_uid,st.st_gid)==(0,0) and not st.st_mode&0o022,'capture_runtime_path_trust');budget.charge('metadata',4096);c.require(not any(k.startswith('system.posix_acl_') for k in os.listxattr(path,follow_symlinks=False)),'capture_runtime_acl')
 fd=budget.open(legacy.PYTHON,c.F)
 try:
  before=os.fstat(fd);budget.st();image=os.stat('/proc/self/exe');c.require(stat.S_ISREG(before.st_mode) and before.st_size<=16*1024*1024 and (before.st_dev,before.st_ino)==(image.st_dev,image.st_ino),'capture_runtime_executable_identity');h=hashlib.sha256()
  while True:
   budget.charge('metadata',65536);raw=os.read(fd,65536)
   if not raw:break
   h.update(raw)
  budget.st();c.require(h.hexdigest()==legacy.PYTHON_SHA256 and c.signature(before)==c.signature(os.fstat(fd))==c.signature(os.stat(legacy.PYTHON,follow_symlinks=False)),'capture_runtime_hash_changed')
 finally:budget.close(fd)
