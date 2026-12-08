"""Root broker composition API. No CLI, live authority creation or transport.
The approved host must retain one Workflow/owner across publication and capture.
"""
import os,time,re
import attestation_core as c
import capture_session as session
import startup_bridge as bridge
import startup_launcher as launcher

def control(workflow,started):
 b=workflow.b;deadline=min(time.monotonic()+20,b.deadline_ns/1000000000);name=b.operation_id+'.capture-control.json'
 while True:
  b.check()
  try:raw=workflow.store._read(name,16384)
  except FileNotFoundError:
   c.require(time.monotonic()<deadline,'startup_authorization_wait_timeout');time.sleep(.05);continue
  d=c.parse(raw);c.require(type(d) is dict and set(d)=={'operation_id','capture_authorization_sha256','phase_authorizations'} and d['operation_id']==b.operation_id,'startup_control_schema');c.require(type(d['phase_authorizations']) is dict and set(d['phase_authorizations'])=={'preflight','postcapture'},'startup_control_phases')
  for digest in [d['capture_authorization_sha256'],*d['phase_authorizations'].values()]:c.require(type(digest) is str and re.fullmatch('[a-f0-9]{64}',digest),'startup_control_digest')
  capture=workflow.store.load(b.operation_id,'capture-with-existing-attestation-only',d['capture_authorization_sha256'],workflow.clock);caller=capture['caller'];c.require(caller['pid']==started['pid'] and caller['invocation_id']==started['invocation_id'] and caller['unit']==session.UNIT,'startup_control_caller')
  return d

def completed(commands,started,budget):
 while True:
  budget.check();code,raw=commands.run('/usr/bin/systemctl',['show',session.UNIT,'-p','LoadState','-p','ActiveState','-p','MainPID','-p','InvocationID','-p','Result','-p','ExecMainStatus'],timeout=3);c.require(code==0,'startup_completion_query');d=dict(line.split('=',1) for line in raw.decode().splitlines() if '=' in line)
  c.require(d.get('InvocationID')==started['invocation_id'] and d.get('LoadState')=='loaded','startup_unit_identity_lost')
  if d.get('ActiveState')=='inactive':
   c.require(d.get('MainPID')=='0' and d.get('Result')=='success' and d.get('ExecMainStatus')=='0','startup_worker_not_successful');return d
  c.require(d.get('ActiveState') not in {'failed','deactivating'},'startup_worker_failed');c.require(d.get('MainPID')==str(started['pid']),'startup_worker_pid_changed');time.sleep(.05)

def capture(workflow,authorization_fd,authorization_sha256,attestation_sha256):
 b=workflow.b;listener=None;reserved=False;commands=launcher.Commands(b)
 try:
  c.require(os.geteuid()==os.getegid()==0,'startup_runtime_root');bridge._broker_pid(os.getpid(),b)
  # Original root start is prepared once before the capture worker is launched.
  import workflow_common as w
  start=c.parse(workflow.store._read(b.operation_id+'.capture-start.json',16384));c.require(type(start) is dict and set(start)=={'format','operation_id','backup_started_at_utc','source_service_invocation_id'} and start['format']=='sysethic-capture-start-v1' and start['operation_id']==b.operation_id,'startup_original_start');c.require(0<=(w.now()-w.timestamp(start['backup_started_at_utc'])).total_seconds()<=240,'startup_original_start_stale')
  raw,_=c.readonly_bytes(authorization_fd,b,uid=0,gid=0);auth=c.parse(raw);c.require(c.sha(raw)==authorization_sha256 and auth['service_invocation_id']==start['source_service_invocation_id'],'startup_start_authorization')
  listener=bridge.listen(b);reserved=True
  started=launcher.launch(workflow,authorization_fd,authorization_sha256,attestation_sha256)
  # Journal exposes only non-secret PID1 identities for the already authorized
  # mechanism to bind the separate capture/preflight/postcapture files.
  import json
  print(json.dumps({'state':'WORKER_WAITING_FOR_CALLER_BOUND_AUTHORIZATION',**started}),flush=True)
  authorized=control(workflow,started);delivery=bridge.serve(workflow,listener,authorized['capture_authorization_sha256'],authorized['phase_authorizations']);done=completed(commands,started,b)
  result={'operation_id':b.operation_id,'unit':session.UNIT,'pid':started['pid'],'invocation_id':started['invocation_id'],'delivery':delivery,'unit_result':done,'state':'WORKER_EXIT_VERIFIED_JOURNAL_AND_BUNDLE_QUALIFICATION_REQUIRED','transport_authorized':False,'authorization_v2_sha256':authorization_sha256}
  # Bound the prior root writer's final serialization and cleanup accounting.
  b.reserve_root_tail(16*1024*1024);b.charge('metadata',65536);result['operation_budget']={'started_monotonic_ns':int(b.start*1000000000),'deadline_monotonic_ns':b.deadline_ns,'used':{k:b.used[k] for k in ('metadata','content','directories','namespace','tracked','symlinks')}}
  from capture_evidence import persist
  receipt=persist(workflow.store,'capture-runtime',result);return dict(result,runtime_receipt_sha256=receipt['sha256'])
 except BaseException:b.abort();workflow.failed=True;raise
 finally:
  if listener is not None:listener.close()
  if reserved:b._counts['fds']-=1
  commands.close()
  lease=getattr(workflow,'_capture_unit_lease',None)
  if lease is not None:lease.close()
