"""Fixed Gate 1 completion launch, after capture exit; never transport or restore."""
import os,time
from pathlib import Path
import attestation_core as c
import attestation_integration as authority
import completion_profile
import startup_bridge
import startup_launcher
import capture_session
FINALIZER_ENTRY_SHA='0e0cecffd1cdf4a2e6b3dd73a3cefabebe139d268d3856c84965d604280199d9'

def launch(workflow,authorization_sha256,runtime_sha256):
 c.require(type(workflow) is authority.Workflow and os.geteuid()==os.getegid()==0,'finalizer_root_workflow');b=workflow.b;workflow._guard();startup_bridge._broker_pid(os.getpid(),b)
 for value in (authorization_sha256,runtime_sha256):c.require(type(value) is str and __import__('re').fullmatch('[a-f0-9]{64}',value),'finalizer_digest')
 # Conservatively cover bounded entry/recipient checks and fixed command images.
 b.charge('metadata',4*1024*1024);fd=None;commands=startup_launcher.Commands(b)
 try:
  b.charge('fds',1)
  try:fd,_=startup_launcher.held(startup_launcher.STAGE/'operator_entry.py',FINALIZER_ENTRY_SHA,65536)
  except BaseException:b._counts['fds']-=1;raise
  b.close(fd);fd=None
  code,raw=commands.run('/usr/bin/systemctl',['show',completion_profile.UNIT,'-p','LoadState'],timeout=3);c.require(code in {0,1} and raw.strip()==b'LoadState=not-found','finalizer_unit_occupied')
  record=c.parse(workflow.store._read(b.operation_id+'.capture-runtime.json',65536));c.require(record['operation_id']==b.operation_id and record['authorization_v2_sha256']==authorization_sha256 and record['state']=='WORKER_EXIT_VERIFIED_JOURNAL_AND_BUNDLE_QUALIFICATION_REQUIRED' and c.sha(c.canonical(record))==runtime_sha256,'finalizer_runtime_binding');properties=completion_profile.properties(b);properties['LoadCredential']='recipient.txt:/home/atlas/sysethic-recipient.txt'
  # No caller path/unit/property is accepted. A durable claim prevents retry on
  # startup uncertainty, including missing response after manager acceptance.
  raw=c.canonical({'operation_id':b.operation_id,'authorization_sha256':authorization_sha256,'runtime_sha256':runtime_sha256,'state':'FINALIZER_START_RESERVED_NO_RETRY'});claim=b.open(b.operation_id+'.finalizer-start.claim.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=workflow.store.fd)
  try:c.require(os.write(claim,raw)==len(raw),'finalizer_claim_short_write');os.fsync(claim)
  finally:b.close(claim)
  os.fsync(workflow.store.fd);args=['--no-block','--quiet','--unit='+completion_profile.UNIT,*['--property='+k+'='+v for k,v in properties.items()],capture_session.adapter.PYTHON,'-I','-S','-B',str(startup_launcher.STAGE/'operator_entry.py'),'finalize',b.operation_id,authorization_sha256,runtime_sha256];code,_=commands.run('/usr/bin/systemd-run',args,timeout=5);c.require(code==0,'finalizer_start_uncertain')
  from unit_lifetime import Lease
  deadline=min(time.monotonic()+10,b.deadline_ns/1000000000)
  while True:
   b.check();status,raw=commands.run('/usr/bin/systemctl',['show',completion_profile.UNIT,'-p','LoadState','-p','MainPID','-p','InvocationID','-p','ActiveState'],timeout=3);state=dict(line.split('=',1) for line in raw.decode().splitlines() if '=' in line);c.require(status==0 and state.get('LoadState')=='loaded' and state.get('ActiveState') not in {'failed','inactive'},'finalizer_start_failed')
   if int(state.get('MainPID','0'))>1 and __import__('re').fullmatch('[a-f0-9]{32}',state.get('InvocationID','')):
    lease=Lease(b,completion_profile.UNIT,pid=int(state['MainPID']),invocation=state['InvocationID']);break
   c.require(time.monotonic()<deadline,'finalizer_main_pid_timeout');time.sleep(.05)
  workflow._finalizer_unit_lease=lease
  from capture_evidence import persist
  persist(workflow.store,'finalizer-release',{'operation_id':b.operation_id,'pid':lease.pid,'invocation_id':lease.invocation,'authorization_sha256':authorization_sha256,'runtime_sha256':runtime_sha256})
  return {'operation_id':b.operation_id,'unit':completion_profile.UNIT,'pid':lease.pid,'invocation_id':lease.invocation,'state':'FINALIZER_STARTED_COMPLETION_AND_JOURNAL_ACCEPTANCE_REQUIRED','transport_authorized':False}
 except BaseException:workflow.failed=True;b.abort();raise
 finally:
  if fd is not None:b.close(fd)
  commands.close()


def wait(workflow,started):
 import workflow_common as w
 import completion_journal
 import privileged_adoption
 b=workflow.b;commands=startup_launcher.Commands(b)
 try:
  while True:
   b.check();code,raw=commands.run('/usr/bin/systemctl',['show',completion_profile.UNIT,'-p','LoadState','-p','ActiveState','-p','MainPID','-p','InvocationID','-p','Result','-p','ExecMainStatus'],timeout=3);state=dict(line.split('=',1) for line in raw.decode().splitlines() if '=' in line);c.require(code==0 and state.get('LoadState')=='loaded' and state.get('InvocationID')==started['invocation_id'],'finalizer_completion_identity')
   if state.get('ActiveState')=='inactive':
    c.require(state.get('MainPID')=='0' and state.get('Result')=='success' and state.get('ExecMainStatus')=='0','finalizer_completion_failure');break
   c.require(state.get('ActiveState') in {'activating','active'} and state.get('MainPID')==str(started['pid']),'finalizer_process_changed');time.sleep(.1)
  directory=w.DISPATCH_ROOT/b.operation_id;fd=privileged_adoption._directory(directory,0,0)
  try:
   data,_=privileged_adoption._read(fd,'complete.json',0,0);report=w.parse(data);c.require(report['operation_id']==b.operation_id and report['status']=='QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED' and report['transport_execution_authorized'] is False,'finalizer_complete_record');completion_journal.verify_complete(directory,report);observed,_=privileged_adoption._read(fd,'01.json',0,0);identity=w.parse(observed)['evidence']['finalizer_identity'];c.require(identity=={'unit':completion_profile.UNIT,'pid':started['pid'],'invocation_id':started['invocation_id']},'finalizer_journal_invocation_binding')
  finally:os.close(fd)
  from capture_evidence import persist
  persist(workflow.store,'gate1-completion-observed',{'operation_id':b.operation_id,'finalizer_invocation_id':started['invocation_id'],'root_complete_sha256':c.sha(data),'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','transport_execution_authorized':False});return report
 except BaseException:workflow.failed=True;b.abort();raise
 finally:
  commands.close();lease=getattr(workflow,'_finalizer_unit_lease',None)
  if lease is not None:lease.close()
