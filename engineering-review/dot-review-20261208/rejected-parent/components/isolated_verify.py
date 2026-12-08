"""Pinned local verifier in a capability-free UID996 service. No restore-test.
The input is a root-private copy, exposed readonly only in this unit namespace.
The helper's disposable local SQLite verification never opens production SQLite.
"""
import os,stat,time
from pathlib import Path
import attestation_core as c
import capture_session as session
import capture_adapter as adapter
import workflow_common as w
import startup_launcher
import capture_evidence
import attestation_integration as a
import secure_directories as directories
import kernel_guard
VERIFY_ENTRY_SHA='420655ca79066def51e853e3e58da6c8420b1875c339018dbcef5dab6ad7ff21'
UNIT='saaoe-qualification-verify.service'
VIEW='/run/saaoe-qualification-verify-v1'
def properties(budget,bundle):
 budget.check();w.bundle_id(bundle);remaining=(budget.deadline_ns-time.monotonic_ns()-10*1000000000)//1000;c.require(0<remaining<=240000000,'local_verify_deadline');source=Path(a.STORAGE)/(budget.operation_id+'.verification')/bundle
 return {'Type':'oneshot','User':'saaoe','Group':'saaoe','WorkingDirectory':'/','UMask':'0077','NoNewPrivileges':'yes','CapabilityBoundingSet':'','AmbientCapabilities':'','PrivateTmp':'yes','PrivateDevices':'yes','PrivateNetwork':'yes','ProtectSystem':'strict','ProtectHome':'yes','ProtectKernelTunables':'yes','ProtectKernelModules':'yes','ProtectControlGroups':'yes','RestrictAddressFamilies':'AF_UNIX','Restart':'no','KillMode':'control-group','TimeoutStartSec':str(remaining)+'us','TimeoutStopSec':'5','SendSIGKILL':'yes','LimitCORE':'0','LimitNOFILE':'32','MemoryMax':'128M','TasksMax':'32','TemporaryFileSystem':VIEW+':ro,mode=0755','BindReadOnlyPaths':str(source)+':'+VIEW+'/'+bundle,'InaccessiblePaths':'/opt/saaoe /var/lib/saaoe-offhost /var/lib/saaoe-backups','NoExecPaths':'/opt/saaoe /var/lib/saaoe-offhost /var/lib/saaoe-backups','Environment':'PATH=/usr/bin:/bin HOME=/nonexistent LANG=C PYTHONDONTWRITEBYTECODE=1'}
def run(authority,bundle):
 c.require(os.geteuid()==os.getegid()==0,'local_verify_root_controller');authority._guard();b=authority.b;kernel_guard.require_ptrace_protection(b);w.bundle_id(bundle.name);c.require(str(bundle)==str(Path(a.STORAGE)/(b.operation_id+'.verification')/bundle.name),'local_verify_input_path');authority.store.check();parent=b.open(b.operation_id+'.verification',c.D,dir_fd=authority.store.fd)
 try:
  directories.validate(parent,a.ROOT_UID,a.ROOT_GID,0o700);expectation_fd=b.open('expectation.json',c.F,dir_fd=parent)
  try:
   b.st();c.require(os.fstat(expectation_fd).st_size<=65536,'local_verify_expectation_size');expectation_raw,_=c.readonly_bytes(expectation_fd,b,uid=a.ROOT_UID,gid=a.ROOT_GID);expected=c.parse(expectation_raw);c.require(expected['bundle']==bundle.name,'local_verify_expectation_binding')
  finally:b.close(expectation_fd)
 finally:b.close(parent)
 commands=startup_launcher.Commands(b);fd=None
 try:
  # The source helper is root-controlled and pinned; execute only system Python.
  b.charge('metadata',12*1024*1024);b.charge('fds',1)
  try:fd,_=startup_launcher.held(Path(adapter.RECOVERY),adapter.RECOVERY_SHA,65536)
  except BaseException:b._counts['fds']-=1;raise
  b.close(fd);fd=None;code,raw=commands.run('/usr/bin/systemctl',['show',UNIT,'-p','LoadState'],timeout=3);c.require(code in {0,1} and raw.strip()==b'LoadState=not-found','local_verify_unit_occupied');props=properties(b,bundle.name);capture_evidence.persist(authority.store,'local-verify-start',{'operation_id':b.operation_id,'bundle':bundle.name,'unit':UNIT,'state':'LOCAL_VERIFY_RESERVED_NO_RETRY'})
  entry=startup_launcher.STAGE/'verify_entry.py';b.charge('fds',1)
  try:entry_fd,_=startup_launcher.held(entry,VERIFY_ENTRY_SHA,65536)
  except BaseException:b._counts['fds']-=1;raise
  b.close(entry_fd);expectation=Path(a.STORAGE)/(b.operation_id+'.verification')/'expectation.json';args=['--quiet','--wait','--pipe','--unit='+UNIT,*['--property='+k+'='+v for k,v in props.items()],'--property=LoadCredential=entry.py:'+str(entry),'--property=LoadCredential=expectation.json:'+str(expectation),adapter.PYTHON,'-I','-S','-B','/run/credentials/'+UNIT+'/entry.py','verify'];code,raw=commands.run('/usr/bin/systemd-run',args,timeout=max(.001,b.deadline_ns/1000000000-time.monotonic()));c.require(code==0,'local_verify_failed_or_uncertain');result=w.parse(raw);c.require(type(result) is dict and result.get('bundle')==bundle.name and result.get('commit')==w.PRODUCTION['commit'] and result.get('integrity')==result.get('schema_preflight')=='ok','local_verify_result_binding');capture_evidence.persist(authority.store,'local-verify-observed',{'operation_id':b.operation_id,'unit':UNIT,'bundle':bundle.name,'result':result,'authority':'PINNED_SYSTEMD_RUN_WAIT_EXIT_AND_FIXED_READONLY_INPUT','transport_authorized':False});return result
 except BaseException:b.abort();raise
 finally:
  if fd is not None:b.close(fd)
  commands.close()
