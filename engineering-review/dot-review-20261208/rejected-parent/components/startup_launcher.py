"""Root-only capture-worker launcher. Never invoked by import or a production CLI.
A valid existing capture-v2 authorization permits startup, not attestation issuance
or transport. RootCoordinator separately consumes the caller-bound grant later.
"""
import os,stat,json,hashlib,time,re,subprocess,signal
from pathlib import Path
import attestation_core as c
import attestation_integration as authority
import capture_session as session
import capture_profile
import startup_bridge as bridge
import gate_preflight
import kernel_guard
STAGE=Path('/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r2-20261203')
CONTRACT_SHA='3b2307ab9fc429e77092d42544688a0489c0063bbe4f474e5a98976eebcf3bdc'
TOOL_PINS={'/usr/bin/systemctl': '37ec607113f55f1b385b4fa75588a43402aec0de57927500763b267713f10f63', '/usr/bin/systemd-run': 'de28cc5757d3789efa5f6fed5659893410469f68b42175d4531f5b34d3a09e16'}
ENV={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','PYTHONDONTWRITEBYTECODE':'1'}

def held(path,pin,limit):
 for parent in [path.parent,*path.parent.parents]:
  info=parent.lstat();c.require(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and not info.st_mode&0o022,'launcher_source_parent')
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
 try:
  before=os.fstat(fd);c.require(stat.S_ISREG(before.st_mode) and before.st_uid==before.st_gid==0 and before.st_nlink==1 and not before.st_mode&0o022 and before.st_size<=limit,'launcher_source_metadata');raw=os.pread(fd,limit+1,0);c.require(len(raw)==before.st_size and c.sha(raw)==pin and c.signature(before)==c.signature(os.fstat(fd))==c.signature(os.stat(path,follow_symlinks=False)),'launcher_source_hash_or_substitution');return fd,raw
 except BaseException:os.close(fd);raise

class Commands:
 def __init__(self,budget):self.b=budget;self.files={}
 def run(self,tool,args,*,timeout):
  c.require(tool in TOOL_PINS and type(args) is list,'launcher_command');self.b.check()
  if tool not in self.files:
   self.b.charge('fds',1)
   try:self.files[tool]=held(Path(tool),TOOL_PINS[tool],4*1024*1024)[0]
   except BaseException:self.b._counts['fds']-=1;raise
  fd=self.files[tool];self.b.charge('fds',4)
  try:
   process=subprocess.Popen(['/proc/self/fd/'+str(fd),*args],executable='/proc/self/fd/'+str(fd),pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd='/',env=ENV,start_new_session=True)
   try:out,err=process.communicate(timeout=min(timeout,max(.001,self.b.deadline_ns/1000000000-time.monotonic())))
   except BaseException:
    try:os.killpg(process.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    process.communicate(timeout=3);raise
   self.b.check();self.b.charge('metadata',len(out)+len(err));c.require(len(out)+len(err)<=65536,'launcher_command_output');return process.returncode,out
  finally:self.b._counts['fds']-=4
 def state(self):
  code,raw=self.run('/usr/bin/systemctl',['show',session.UNIT,'-p','LoadState','-p','ActiveState','-p','MainPID','-p','InvocationID'],timeout=3);state=dict(line.split('=',1) for line in raw.decode().splitlines() if '=' in line);c.require(state.get('LoadState') is not None and code in {0,1},'launcher_unit_query');return state
 def close(self):
  for fd in self.files.values():self.b.close(fd)
  self.files.clear()

def launch(workflow,authorization_fd,authorization_sha256,attestation_sha256):
 c.require(type(workflow) is authority.Workflow and os.geteuid()==os.getegid()==0,'launcher_root_workflow');b=workflow.b;b.check();c.require(b.limits.metadata<=128*1024*1024 and b.limits.fds<=16,'launcher_root_budget');c.require(b.operation_id!='133fedbee82d3ddfa7d4e7bd50339ebe','historical_operation_forbidden')
 # The small existing authorization is authenticated as a root-controlled FD.
 raw,_=c.readonly_bytes(authorization_fd,b,uid=0,gid=0);c.require(len(raw)<=16384 and c.sha(raw)==authorization_sha256,'launcher_authorization_hash');auth=session.legacy.authorization(c.parse(raw),clock=workflow.clock);c.require(auth['operation_id']==b.operation_id and 0<=(workflow.clock()-authority.utc(auth['source_binding_verified_at_utc'])).total_seconds()<=60,'launcher_authorization_binding')
 bridge._broker_pid(os.getpid(),b);source_pid=session.check_source_invocation(b,auth['service_invocation_id']);workflow.store.check();published,material=workflow.store.open_attestation(b.operation_id,attestation_sha256)
 try:
  doc=c.parse(material);c.require(doc['operation_id']==b.operation_id and doc['deployment']['source_service_invocation_id']==auth['service_invocation_id'],'launcher_attestation_binding')
 finally:b.close(published)
 gate_preflight.require_accepted(workflow,auth,doc,source_pid,attestation_sha256);kernel_guard.require_ptrace_protection(b)
 # Bound fixed source/code verification and subprocess native descriptors. Byte and
 # directory reservations are never refunded. Static source paths are root-private;
 # the worker independently rechecks every copied code digest before execution.
 b.charge('metadata',16*1024*1024);b.charge('directories',64);
 contract_fd=None;capsule_fd=None;commands=Commands(b)
 try:
  b.charge('fds',1)
  try:contract_fd,contract_raw=held(STAGE/'startup-contract.json',CONTRACT_SHA,32768)
  except BaseException:b._counts['fds']-=1;raise
  contract=c.parse(contract_raw);b.close(contract_fd);contract_fd=None;c.require(set(contract)=={'format','code_pins','entry_sha256'} and contract['format']=='sysethic-startup-code-v1','launcher_contract')
  codepins=contract['code_pins'];c.require(type(codepins) is dict and 0<len(codepins)<=64,'launcher_code_inventory')
  state=commands.state();c.require(state['LoadState']=='not-found','launcher_unit_occupied')
  credentials=[]
  for name,pin in {**codepins,'entry.py':contract['entry_sha256']}.items():
   c.require('/' not in name and name not in {'.','..'},'launcher_code_leaf');path=STAGE/'components'/name if name!='entry.py' else STAGE/'worker_entry.py';b.charge('fds',1)
   try:fd,_=held(path,pin,131072)
   except BaseException:b._counts['fds']-=1;raise
   b.close(fd);credentials.append('LoadCredential='+name+':'+str(path))
  # launch.json is an existing root-controlled, exclusive operation input. It
  # contains no authorization or secrets and cannot select an executable/path.
  capsule=Path(authority.STORAGE)/(b.operation_id+'.launch-input.json');data=workflow.store._read(b.operation_id+'.launch-input.json',16384);c.require(c.parse(data)=={'format':'sysethic-gate1-startup-v1','operation_id':b.operation_id,'schema_sha256':codepins['attestation.schema.json']},'launcher_capsule_binding');credentials.append('LoadCredential=launch.json:'+str(capsule))
  properties=capture_profile.properties(b.operation_id,budget=b);args=['--no-block','--quiet','--unit='+session.UNIT,*[x for k,v in properties.items() for x in ['--property='+k+'='+v]],*['--property='+v for v in credentials],session.adapter.PYTHON,'-I','-S','-B','/run/credentials/'+session.UNIT+'/entry.py','worker']
  workflow.store.check();intent=c.canonical({'operation_id':b.operation_id,'authorization_sha256':authorization_sha256,'attestation_sha256':attestation_sha256,'entry_sha256':contract['entry_sha256'],'state':'WORKER_START_RESERVED_NO_RETRY'});b.charge('metadata',len(intent));reserve=b.open(b.operation_id+'.worker-start.claim.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=workflow.store.fd)
  try:c.require(os.write(reserve,intent)==len(intent),'launcher_claim_short_write');os.fsync(reserve)
  finally:b.close(reserve)
  os.fsync(workflow.store.fd);b.check();c.require(workflow.clock()<=authority.utc(auth['expires_at_utc']),'launcher_expired_before_start');code,_=commands.run('/usr/bin/systemd-run',args,timeout=5);c.require(code==0,'launcher_start_uncertain')
  deadline=min(time.monotonic()+10,b.deadline_ns/1000000000)
  while True:
   b.check();state=commands.state();c.require(state['ActiveState'] not in {'failed','inactive'},'launcher_worker_exit_before_ticket')
   if int(state.get('MainPID','0'))>1 and re.fullmatch('[a-f0-9]{32}',state.get('InvocationID','')):
    from unit_lifetime import Lease
    workflow._capture_unit_lease=Lease(b,session.UNIT,pid=int(state['MainPID']),invocation=state['InvocationID'])
    return {'operation_id':b.operation_id,'unit':session.UNIT,'pid':int(state['MainPID']),'invocation_id':state['InvocationID'],'state':'WORKER_STARTED_CAPTURE_AUTHORIZATION_NOT_YET_CONSUMED'}
   c.require(time.monotonic()<deadline,'launcher_start_timeout_uncertain');time.sleep(.05)
 except BaseException:
  b.abort();workflow.failed=True
  # Keep the durable intent and every existing output. No replacement/start retry,
  # reset, unit-name switch, credential fallback or automatic authorization exists.
  raise
 finally:
  if contract_fd is not None:b.close(contract_fd)
  commands.close()
