"""Operation-bound capture integration. No launcher, authorization issuer or CLI.

Root coordinator consumes separately approved existing authorization records;
worker accepts only a root-controlled descriptor and authenticates itself via
PID1. Installation, root ticket delivery and systemd execution are separate gates.
"""
import datetime,os,re,socket,stat,struct,sys,time,math
from dataclasses import replace
from pathlib import Path
import attestation_core as c
import attestation_integration as ai
import attested_release as ar
import capture_adapter as adapter
import privileged_dispatcher as legacy
import supplemental_namespace
import capture_profile
import budgeted_inventory
from operation_budget import OperationBudget
from managed_bus import Manager,release as release_manager

ACTOR=(996,987)
UNIT='saaoe-qualification-capture.service'
DEPLOYMENT='/opt/saaoe'
DATABASE='/opt/saaoe/data/saaoe.db'
OUTPUT_ROOT=Path('/var/lib/saaoe-backups')
ENV={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','PYTHONDONTWRITEBYTECODE':'1'}
TRACKED_LINKS={'src/venv/bin/python':'python3','src/venv/bin/python3':'/usr/bin/python3','src/venv/bin/python3.12':'python3','src/venv/lib64':'lib'}
FIELDS={'budget_duration_ns','schema_sha256','source_service_pid','budget_started_monotonic_ns','format','operation_id','caller','issued_at_utc','expires_at_utc','deployment_root','attestation_sha256','reference_sha256','policy_sha256','capture_authorization_sha256','capture_preflight_receipt','phase_grants'}
GRANT={'operation_id','authorization_sha256','attestation_sha256','reference_sha256','policy_sha256','issued_at_utc','expires_at_utc','phase','nonce'}

def root_budget(operation):return OperationBudget(operation,limits=replace(c.Limits(),metadata=128*1024*1024,content=256*1024*1024,fds=16,seconds=240))
def worker_budget(operation):return OperationBudget(operation,limits=replace(c.Limits(),metadata=384*1024*1024,content=2048*1024*1024,directories=16384,namespace=131072,fds=48,seconds=240))

def now():return datetime.datetime.now(datetime.timezone.utc)
def check_source_invocation(budget,expected):
 manager=Manager(budget);owner=manager.owner();path=manager.scalar(manager.call(owner,'/org/freedesktop/systemd1','org.freedesktop.systemd1.Manager','GetUnit','s','saaoe.service'),'o')
 c.require(type(path) is str and re.fullmatch('/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+',path),'source_unit_path')
 ui='org.freedesktop.systemd1.Unit';si='org.freedesktop.systemd1.Service'
 pid=manager.prop(owner,path,si,'MainPID','u');c.require(type(pid) is int and pid>1 and manager.prop(owner,path,ui,'Id','s')=='saaoe.service' and manager.prop(owner,path,ui,'ActiveState','s')=='active','source_service_inactive')
 invocation=manager.prop(owner,path,ui,'InvocationID','ay');c.require(type(invocation) is list and bytes(invocation).hex()==expected,'source_invocation_changed')
 c.require(manager.owner()==owner,'source_manager_changed');return pid

def validate_ticket(raw,digest,budget,clock=now):
 c.require(c.sha(raw)==digest,'capture_ticket_digest');d=c.parse(raw)
 c.require(type(d) is dict and set(d)==FIELDS and d['format']=='sysethic-capture-session-v2','capture_ticket_schema')
 duration=d['budget_duration_ns'];c.require(type(duration) is int and 0<duration<=240*1000000000,'capture_operation_duration');started=d['budget_started_monotonic_ns'];c.require(type(started) is int and 0<=time.monotonic_ns()-started<=duration,'capture_operation_start')
 c.require(d['operation_id']==budget.operation_id and d['deployment_root']==DEPLOYMENT,'capture_ticket_location_or_operation')
 for key in ('schema_sha256','attestation_sha256','reference_sha256','policy_sha256','capture_authorization_sha256'):c.require(type(d[key]) is str and re.fullmatch('[a-f0-9]{64}',d[key]),'capture_ticket_hash')
 start,end=ai.utc(d['issued_at_utc']),ai.utc(d['expires_at_utc']);c.require(start<=clock()<=end and 0<(end-start).total_seconds()<=300,'capture_ticket_expired')
 c.require(type(d['source_service_pid']) is int and d['source_service_pid']>1,'capture_source_pid')
 receipt=d['capture_preflight_receipt'];c.require(type(receipt) is dict and set(receipt)=={'operation_id','authorization_v2','attestation_sha256','transport_authorized'} and receipt['operation_id']==d['operation_id'] and receipt['attestation_sha256']==d['attestation_sha256'] and receipt['transport_authorized'] is False,'capture_preflight_receipt')
 v2=legacy.authorization(receipt['authorization_v2'],clock=clock)
 c.require(v2['operation_id']==d['operation_id'] and ai.utc(v2['authorized_at_utc'])<=start and end<=ai.utc(v2['expires_at_utc']),'capture_ticket_interval')
 c.require(0<=(clock()-ai.utc(v2['source_binding_verified_at_utc'])).total_seconds()<=60,'capture_source_stale')
 caller=d['caller'];c.require(type(caller) is dict and set(caller)==ai.CALLER_FIELDS and caller['unit']==UNIT and caller['uid']==996 and caller['gid']==987,'capture_ticket_caller')
 for key in ('pid','uid','gid','start_ticks','job_id'):c.require(type(caller[key]) is int and caller[key]>=0,'capture_caller_number')
 c.require(caller['pid']>1 and caller['start_ticks']>0 and type(caller['invocation_id']) is str and re.fullmatch('[a-f0-9]{32}',caller['invocation_id']) and caller['cgroup']=='/system.slice/'+UNIT and caller['job_path']==('/' if caller['job_id']==0 else '/org/freedesktop/systemd1/job/'+str(caller['job_id'])),'capture_caller_binding')
 c.require(type(d['phase_grants']) is dict and set(d['phase_grants'])=={'preflight','postcapture'},'capture_phase_grants')
 for phase,g in d['phase_grants'].items():
  c.require(type(g) is dict and set(g)==GRANT and g['phase']==phase,'capture_phase_grant_schema')
  c.require(all(g[k]==d[k] for k in ('operation_id','attestation_sha256','reference_sha256','policy_sha256')),'capture_phase_grant_binding')
  for key in ('authorization_sha256','nonce'):c.require(type(g[key]) is str and re.fullmatch('[a-f0-9]{64}',g[key]),'capture_phase_grant_hash')
  c.require(start<=ai.utc(g['issued_at_utc'])<=ai.utc(g['expires_at_utc'])<=end,'capture_phase_grant_interval')
 c.require(d['phase_grants']['preflight']['nonce']!=d['phase_grants']['postcapture']['nonce'] and d['phase_grants']['preflight']['authorization_sha256']!=d['phase_grants']['postcapture']['authorization_sha256'],'capture_phase_replay')
 return d

class RootCoordinator:
 """Compose existing root authorization stages; never publish or issue authority."""
 def __init__(self,workflow):
  c.require(type(workflow) is ai.Workflow and os.geteuid()==os.getegid()==0,'root_workflow_required');self.workflow=workflow;self.b=workflow.b;c.require(self.b.limits.metadata<=128*1024*1024 and self.b.limits.fds<=16,'capture_root_budget_partition');self.prepared=False;self.phases=[];self.ticket=None
 def prepare(self,connection,capture_digest,phase_digests):
  c.require(not self.prepared and type(phase_digests) is dict and set(phase_digests)=={'preflight','postcapture'},'coordinator_single_use');self.prepared=True
  try:
   op=self.b.operation_id;w=self.workflow;capture=w.store.load(op,'capture-with-existing-attestation-only',capture_digest,w.clock);phase_auth={}
   for phase in ('preflight','postcapture'):
    auth=w.store.load(op,'deliver-'+phase+'-only',phase_digests[phase],w.clock)
    c.require(auth['caller']==capture['caller'] and all(auth[k]==capture[k] for k in ('attestation_sha256','reference_sha256','policy_sha256')),'coordinator_authorization_binding');phase_auth[phase]=auth
   c.require(connection.family==socket.AF_UNIX and connection.type&0xf==socket.SOCK_SEQPACKET,'coordinator_socket')
   peer=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));self.b.charge('fds',1)
   try:pidfd=os.pidfd_open(peer[0])
   except BaseException:self.b._counts['fds']-=1;raise
   try:Manager(self.b).verify(peer,capture['caller'],pidfd)
   finally:self.b.close(pidfd)
   source_pid=check_source_invocation(self.b,capture['capture_authorization']['service_invocation_id'])
   receipt=w.capture_preflight(op,capture_digest)
   grants={phase:{'phase':phase,'authorization_sha256':phase_digests[phase],**{key:auth[key] for key in ('operation_id','attestation_sha256','reference_sha256','policy_sha256','issued_at_utc','expires_at_utc','nonce')}} for phase,auth in phase_auth.items()}
   ticket={'budget_duration_ns':min(int(self.b.limits.seconds*1000000000),self.b.deadline_ns-int(self.b.start*1000000000)),'schema_sha256':c.sha(c.canonical(w.schema)),'source_service_pid':source_pid,'budget_started_monotonic_ns':int(self.b.start*1000000000),'format':'sysethic-capture-session-v2','operation_id':op,'caller':capture['caller'],'issued_at_utc':capture['issued_at_utc'],'expires_at_utc':capture['expires_at_utc'],'deployment_root':DEPLOYMENT,**{k:capture[k] for k in ('attestation_sha256','reference_sha256','policy_sha256')},'capture_authorization_sha256':capture_digest,'capture_preflight_receipt':receipt,'phase_grants':grants}
   raw=c.canonical(ticket);c.require(len(raw)<=16384,'capture_ticket_size');validate_ticket(raw,c.sha(raw),self.b,w.clock);self.ticket=ticket;return raw
  except BaseException:self.b.abort();w=self.workflow;w.failed=True;raise
 def deliver(self,connection,phase):
  c.require(self.ticket is not None and phase==('preflight' if not self.phases else 'postcapture') and len(self.phases)<2,'coordinator_phase_order')
  try:
   c.require(check_source_invocation(self.b,self.ticket['capture_preflight_receipt']['authorization_v2']['service_invocation_id'])==self.ticket['source_service_pid'],'source_service_pid_changed')
   result=self.workflow.deliver(connection,self.b.operation_id,self.ticket['phase_grants'][phase]['authorization_sha256'],phase);self.phases.append(phase);return result
  except BaseException:self.b.abort();self.workflow.failed=True;raise

 def close(self):release_manager(self.b)

class WorkerSession:
 """One worker, one authoritative budget, two authenticated descriptor phases."""
 def __init__(self,ticket_fd,ticket_sha256,budget,schema,connection_factory):
  c.require(type(budget) is OperationBudget and callable(connection_factory),'capture_session_context');c.require(budget.limits.metadata<=384*1024*1024 and budget.limits.fds<=48,'capture_worker_budget_partition');c.require(not getattr(budget,'_capture_session_claimed',False),'capture_session_budget_reuse');budget._capture_session_claimed=True
  budget.st();c.require(os.fstat(ticket_fd).st_size<=16384,'capture_ticket_size');raw,_=c.readonly_bytes(ticket_fd,budget,uid=0,gid=0);c.require(len(raw)<=16384,'capture_ticket_size')
  self.b=budget;self.ticket=validate_ticket(raw,ticket_sha256,budget);budget.start=min(budget.start,self.ticket['budget_started_monotonic_ns']/1000000000);budget.restrict_deadline_ns(min(budget.deadline_ns,self.ticket['budget_started_monotonic_ns']+self.ticket['budget_duration_ns']));budget.check();c.require(c.canonical(self.ticket)==raw,'capture_ticket_not_canonical');self.digest=ticket_sha256;c.require(c.sha(c.canonical(schema))==self.ticket['schema_sha256'],'capture_schema_binding');self.schema=schema;self.connect=connection_factory;self.used=False;self.view=None;self.preflight=None
 def _identity(self):
  c.require(sys.flags.isolated and sys.flags.no_site and sys.executable==adapter.PYTHON and dict(os.environ)==ENV,'capture_worker_environment')
  c.require((os.geteuid(),os.getegid())==(996,987) and os.getgroups() in ([],[987]),'capture_worker_identity')
  capture_profile.verify_runtime_image(self.b)
  self.b.charge('fds',1)
  try:pidfd=os.pidfd_open(os.getpid())
  except BaseException:self.b._counts['fds']-=1;raise
  try:
   manager=Manager(self.b);manager.verify((os.getpid(),996,987),self.ticket['caller'],pidfd);owner=manager.owner();path=manager.scalar(manager.call(owner,'/org/freedesktop/systemd1','org.freedesktop.systemd1.Manager','GetUnitByPID','u',str(os.getpid())),'o')
   c.require(type(path) is str and re.fullmatch('/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+',path),'capture_profile_unit_path');capture_profile.verify(manager,owner,path,self.b.operation_id,budget=self.b);c.require(manager.owner()==owner,'capture_profile_manager_changed')
  finally:self.b.close(pidfd)
 def _receive(self,phase,sink=None):
  self.b.charge('fds',1);connection=None
  try:
   connection=self.connect(phase);return ai.Consumer(self.b,self.schema,self.ticket['phase_grants'][phase]).run(connection,deployment_root=DEPLOYMENT,link_policy={r['path']:r['target_utf8'] for r in self.view.doc['records'] if r['kind']=='symlink'} if self.view is not None else TRACKED_LINKS,descriptor_sink=sink)
  finally:
   if connection is not None:connection.close()
   self.b._counts['fds']-=1
 def run(self):
  c.require(not self.used,'capture_session_single_use');self.used=True
  try:
   self._identity();validate_ticket(c.canonical(self.ticket),self.digest,self.b)
   v2=self.ticket['capture_preflight_receipt']['authorization_v2'];c.require(check_source_invocation(self.b,v2['service_invocation_id'])==self.ticket['source_service_pid'],'source_service_pid_changed')
   # Conservative fixed reservation covers the pinned <=64 KiB helper source,
   # fixed directory/fdinfo checks and temporary loader descriptors. No refund
   # of bytes or visits; only descriptor capacity is released.
   self.b.charge('metadata',256*1024);self.b.charge('directories',32);self.b.charge('fds',8)
   try:helper=adapter.load_helper(adapter.RECOVERY,adapter.RECOVERY_SHA)
   finally:self.b._counts['fds']-=8
   self._capture_guard()
   def receive_view(fd,doc,result):
    c.require(doc['implementations']['recovery_helper_sha256']==adapter.RECOVERY_SHA and doc['implementations']['trusted_interpreter_path']==adapter.PYTHON and doc['implementations']['trusted_interpreter_sha256']==legacy.PYTHON_SHA256,'capture_attested_toolchain_mismatch')
    c.require(doc['deployment']['source_service_invocation_id']==v2['service_invocation_id'] and doc['deployment']['source_database']['path']==DATABASE,'capture_source_attestation_mismatch')
    anchors={key:self.ticket[key] for key in ('operation_id','attestation_sha256','reference_sha256','policy_sha256','capture_authorization_sha256')}
    self.view=ar.AttestedRelease(fd,self.schema,anchors=anchors,budget=self.b,release_paths=helper.RELEASE_PATHS,authorize_phase=self._phase,operation_guard=self._capture_guard)
   self.preflight=self._receive('preflight',receive_view);c.require(self.view is not None,'capture_attested_view_missing')
   # Existing root qualification coordinator exclusively creates this workspace.
   # This worker neither provisions parents nor chooses an alternate destination.
   output=OUTPUT_ROOT/('.qualification-'+self.b.operation_id)/'capture'
   chain=c.open_root(str(output),self.b)
   try:
    self.b.charge('directories',len(chain));mount=self.b.mount(chain[0][2])
    for _,_,fd,_ in chain:c.require(self.b.mount(fd)==mount,'capture_output_mount_transition')
    st=os.fstat(chain[-1][2]);c.require(stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid)==ACTOR and stat.S_IMODE(st.st_mode)==0o700,'capture_output_identity')
    c.check_lineage(chain,self.b)
    # Preserve the pinned helper's symlink rejection. Its pathname writes
    # remain non-atomic; held lineage is reconciled after the helper returns.
    # Runtime qualification must also constrain writes to this exact workspace.
    result=adapter.capture_with_attested_view(DATABASE,DEPLOYMENT,output,helper=helper,inventory_snapshot=lambda:budgeted_inventory.production_inventory(self.b),view=self.view)
    c.check_lineage(chain,self.b);result['bundle_path']=str(output/Path(result['bundle_path']).name)
   finally:
    for _,_,fd,_ in reversed(chain):self.b.close(fd)
   c.require(self.b._leases=={'preflight','postcapture'} and result['sqlite_backup_calls']==1,'capture_session_incomplete');result['authority_scope']='capture_consumed_no_transport_authority';return result
  except BaseException:self.b.abort();raise
  finally:release_manager(self.b)
 def _capture_guard(self):
  self.b.check();c.require(c.sha(c.canonical(self.ticket))==self.digest,'capture_ticket_mutated');c.require(now()<=ai.utc(self.ticket['expires_at_utc']),'capture_session_expired')
 def _phase(self,phase,binding):
  self._capture_guard()
  c.require(c.sha(c.canonical(self.ticket))==self.digest,'capture_ticket_mutated')
  c.require(check_source_invocation(self.b,self.ticket['capture_preflight_receipt']['authorization_v2']['service_invocation_id'])==self.ticket['source_service_pid'],'source_service_pid_changed')
  c.require(now()<=ai.utc(self.ticket['expires_at_utc']),'capture_session_expired')
  if phase=='preflight':
   c.require(self.preflight is not None,'capture_preflight_not_complete');result=self.preflight;self.preflight=None
  else:c.require(phase=='postcapture','capture_phase');result=self._receive(phase)
  return {'binding':dict(binding),'verification':result,'budget':self.b}
