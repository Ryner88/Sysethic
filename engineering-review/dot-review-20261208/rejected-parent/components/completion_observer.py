"""Root post-capture observer. Library only; never starts a capture or transport.
Read-only access to the attestation store does not acquire/reset its publisher
owner. It can publish only the separate captured-evidence handoff after checking
an already-consumed capture authorization and both phase records.
"""
import os,stat,sys,json,selectors,subprocess,signal,time,hashlib
import secure_directories as directories
import isolated_verify
from pathlib import Path
import attestation_core as c
import attestation_integration as a
import capture_session as session
import capture_adapter as adapter
import workflow_common as w
import captured_qualification as q
import capture_evidence
import gate1_completion
from startup_launcher import held,ENV
from managed_bus import release as release_manager
JOURNALCTL='/usr/bin/journalctl'
JOURNALCTL_SHA='0b08431236d5c8249b42994c00b401b3c093dee837e0465a53658057820d05b7'
class ReadStore:
 def __init__(self,budget):
  self.b=budget;self.closed=False;self.lineage=a.FixedStore._open_installation_root(self);self.fd=self.lineage[-1][2];self.initial=self.b.sig(self.fd)
 check=a.FixedStore.check
 close=a.FixedStore.close
 _op=a.FixedStore._op
 _read=a.FixedStore._read
 publication_ready=a.FixedStore.publication_ready
 open_attestation=a.FixedStore.open_attestation

def root_runtime(operation,runtime_sha256):
 w.require(os.geteuid()==os.getegid()==0,'observer_root_required');operation=w.operation(operation);budget=session.root_budget(operation);reader=ReadStore(budget)
 try:raw=reader._read(operation+'.capture-runtime.json',65536);w.require(c.sha(raw)==w.hash_value(runtime_sha256),'observer_runtime_hash');runtime=c.parse(raw)
 finally:reader.close()
 w.require(runtime['operation_id']==operation and runtime['state']=='WORKER_EXIT_VERIFIED_JOURNAL_AND_BUNDLE_QUALIFICATION_REQUIRED' and runtime['transport_authorized'] is False,'observer_runtime_binding');origin=runtime['operation_budget'];w.exact(origin,{'started_monotonic_ns','deadline_monotonic_ns','used'});w.require(type(origin['started_monotonic_ns']) is int and type(origin['deadline_monotonic_ns']) is int and 0<origin['deadline_monotonic_ns']-origin['started_monotonic_ns']<=240000000000,'observer_runtime_budget')
 budget.origin_started_monotonic_ns=origin['started_monotonic_ns'];budget.start=min(budget.start,(origin['started_monotonic_ns']-1024)/1000000000);budget.restrict_deadline_ns(min(budget.deadline_ns,origin['deadline_monotonic_ns']));w.exact(origin['used'],{'metadata','content','directories','namespace','tracked','symlinks'})
 for key,value in origin['used'].items():w.require(type(value) is int and value>=0,'observer_runtime_counts');budget.charge(key,value)
 # Covers the prior broker's bounded final-record write and final lineage reads.
 budget.charge('metadata',1024*1024);return runtime,budget

class Authority:
 def __init__(self,budget,authorization_fd,authorization_sha256):
  w.require(os.geteuid()==os.getegid()==0,'observer_root_required');self.b=budget;self.clock=w.now;self.failed=False;raw,_=c.readonly_bytes(authorization_fd,budget,uid=0,gid=0);w.require(c.sha(raw)==w.hash_value(authorization_sha256),'observer_authorization_hash');self.authorization_sha256=authorization_sha256;self.auth=session.legacy.authorization(c.parse(raw));w.require(self.auth['operation_id']==budget.operation_id,'observer_authorization_operation');self.store=ReadStore(budget)
 def _guard(self):self.b.check();w.require(not self.failed and self.clock()<=w.timestamp(self.auth['expires_at_utc']),'observer_expired_or_failed')
 def close(self):self.store.close();release_manager(self.b)
 def context(self,auth,proof):
  self._guard();w.require(auth==self.auth and auth['service_invocation_id']==proof['source_service_invocation_id'],'observer_authorization_changed');ticket=c.parse(self.store._read(self.b.operation_id+'.capture-ticket.json',16384));w.require(session.check_source_invocation(self.b,auth['service_invocation_id'])==ticket['source_service_pid'],'observer_source_pid_changed')
  path=Path(w.PRODUCTION['database_path']);chain=c.open_root(str(path.parent),self.b);fd=None
  try:
   fd=self.b.open(path.name,c.F,dir_fd=chain[-1][2]);self.b.st();info=os.fstat(fd);entry=os.stat(path.name,dir_fd=chain[-1][2],follow_symlinks=False);w.require(stat.S_ISREG(info.st_mode) and (info.st_dev,info.st_ino)==(w.PRODUCTION['device'],w.PRODUCTION['inode']) and (info.st_uid,info.st_gid)==(w.WORKER_UID,w.WORKER_GID) and stat.S_IMODE(info.st_mode)==0o600 and c.signature(info)==c.signature(entry),'observer_source_identity_changed');c.check_lineage(chain,self.b);return True
  finally:
   if fd is not None:self.b.close(fd)
   for _,_,parent,_ in reversed(chain):self.b.close(parent)

def journal_rows(budget,start,end):
 budget.check();budget.charge('metadata',4*1024*1024);budget.charge('fds',5);fd=None;process=None;selector=selectors.DefaultSelector();out=bytearray()
 try:
  fd,_=held(Path(JOURNALCTL),JOURNALCTL_SHA,4*1024*1024);args=['/proc/self/fd/'+str(fd),'--system','--no-pager','-o','json','-b','-u',w.CAPTURE_UNIT,'--since','@'+str(w.timestamp(start).timestamp()),'--until','@'+str(w.timestamp(end).timestamp())];process=subprocess.Popen(args,executable=args[0],pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,cwd='/',start_new_session=True);selector.register(process.stdout,selectors.EVENT_READ);deadline=min(time.monotonic()+10,budget.deadline_ns/1000000000)
  while selector.get_map():
   budget.check();w.require(time.monotonic()<deadline,'observer_journal_timeout')
   for key,_ in selector.select(min(.1,max(0,deadline-time.monotonic()))):
    raw=os.read(key.fileobj.fileno(),65536)
    if not raw:selector.unregister(key.fileobj);continue
    budget.charge('metadata',len(raw));out.extend(raw);w.require(len(out)<=1024*1024,'observer_journal_output_limit')
  w.require(process.wait(timeout=max(.001,deadline-time.monotonic()))==0,'observer_journal_exit');lines=bytes(out).splitlines();w.require(0<len(lines)<=10000,'observer_journal_count')
  fields={'__REALTIME_TIMESTAMP','__MONOTONIC_TIMESTAMP','_BOOT_ID','_PID','_UID','_GID','_SYSTEMD_UNIT','_SYSTEMD_INVOCATION_ID','_COMM','_EXE','_TRANSPORT','INVOCATION_ID','UNIT','MESSAGE_ID','JOB_RESULT','UNIT_RESULT','RESULT'};rows=[]
  for line in lines:
   row=w.parse(line);safe={k:v for k,v in row.items() if k in fields};message=row.get('MESSAGE')
   if isinstance(message,str) and message.startswith('{'):
    payload=w.parse(message)
    if isinstance(payload,dict) and 'published' in payload:w.exact(payload,{'published','commit','integrity','application_health'});safe['MESSAGE']=json.dumps(payload)
   rows.append(safe)
  return rows
 finally:
  if process is not None:
   if process.poll() is None:
    try:os.killpg(process.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    process.wait(timeout=3)
   if process.stdout is not None:process.stdout.close()
  selector.close()
  if fd is not None:os.close(fd)
  budget._counts['fds']-=5

ROOT_UID=0
ROOT_GID=0

def artifact_hash(budget,directory,name,*,copy_to=None):
 fd=budget.open(name,c.F,dir_fd=directory);output=None
 try:
  before=os.fstat(fd);budget.st();w.require(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid)==(w.WORKER_UID,w.WORKER_GID) and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1 and before.st_size<=64*1024*1024,'observer_artifact_metadata')
  if copy_to is not None:output=budget.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=copy_to)
  digest=hashlib.sha256();amount=0
  while True:
   budget.check();raw=os.read(fd,65536)
   if not raw:break
   amount+=len(raw);w.require(amount<=before.st_size,'observer_artifact_growth');digest.update(raw)
   if output is not None:
    rest=memoryview(raw)
    while rest:
     count=os.write(output,rest);w.require(count>0,'observer_copy_short_write');rest=rest[count:]
  budget.st();w.require(amount==before.st_size and c.signature(before)==c.signature(os.fstat(fd))==c.signature(os.stat(name,dir_fd=directory,follow_symlinks=False)),'observer_artifact_mutation')
  if output is not None:os.fsync(output)
  return digest.hexdigest()
 finally:
  if output is not None:budget.close(output)
  budget.close(fd)

def private_verification_copy(authority,bundle,names):
 b=authority.b;b.charge('fds',1)
 try:source=directories.open_directory(bundle)
 except BaseException:b._counts['fds']-=1;raise
 target=None;parent=None
 try:
  directories.validate(source,w.WORKER_UID,w.WORKER_GID,0o700);b.charge('fds',1)
  try:parent=directories.create(authority.store.fd,b.operation_id+'.verification',ROOT_UID,ROOT_GID)
  except BaseException:b._counts['fds']-=1;raise
  b.charge('fds',1)
  try:target=directories.create(parent,bundle.name,ROOT_UID,ROOT_GID)
  except BaseException:b._counts['fds']-=1;raise
  hashes={name:artifact_hash(b,source,name,copy_to=target) for name in sorted(names)}
  # Parent stays root-private; only PID1's private readonly bind exposes the copy.
  for name in sorted(names):
   handle=b.open(name,c.F,dir_fd=target)
   try:os.fchown(handle,w.WORKER_UID,w.WORKER_GID);os.fchmod(handle,0o600);os.fsync(handle)
   finally:b.close(handle)
  os.fchown(target,w.WORKER_UID,w.WORKER_GID);os.fchmod(target,0o700);os.fsync(target);os.fsync(parent);authority.store.check();return source,parent,target,hashes
 except BaseException:
  for fd in (source,parent,target):
   if fd is not None:b.close(fd)
  raise

def observe(authority,runtime,approved_versions):
 authority._guard();b=authority.b;store=authority.store;op=b.operation_id;w.require(runtime['authorization_v2_sha256']==authority.authorization_sha256,'observer_runtime_authorization');ticket=c.parse(store._read(op+'.capture-ticket.json',16384));start=c.parse(store._read(op+'.capture-start.json',16384));w.require(start['operation_id']==op and ticket['capture_preflight_receipt']['authorization_v2']==authority.auth,'observer_consumed_authorization');identity=runtime['unit_result'];w.require(identity['ActiveState']=='inactive' and identity['MainPID']=='0' and identity['Result']=='success' and identity['ExecMainStatus']=='0' and identity['InvocationID']==runtime['invocation_id'],'observer_unit_completion');end=w.now().isoformat();rows=journal_rows(b,start['backup_started_at_utc'],end);boot=gate1_completion.current_boot_id()
 capture=w.SNAPSHOTS/('.qualification-'+op)/'capture';directory=w.no_links(capture);s=directory.stat();w.require(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid)==(w.WORKER_UID,w.WORKER_GID) and stat.S_IMODE(s.st_mode)==0o700,'observer_capture_directory');paths=list(directory.iterdir());w.require(len(paths)==1,'observer_single_bundle');bundle=w.no_links(paths[0]);w.bundle_id(bundle.name);names={p.name for p in bundle.iterdir()};w.require({'database.sqlite3','manifest.json','verification.json','release.tar.gz'}<=names and names<={'database.sqlite3','manifest.json','verification.json','release.tar.gz','database.sqlite3-wal','database.sqlite3-shm'},'observer_bundle_inventory');total=0;hashes={}
 for name in sorted(names):
  path=bundle/name;info=path.lstat();w.require(stat.S_ISREG(info.st_mode) and (info.st_uid,info.st_gid)==(w.WORKER_UID,w.WORKER_GID) and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and info.st_size<=64*1024*1024,'observer_artifact_metadata');total+=info.st_size
 b.charge('content',16*total);b.charge('metadata',256*1024);source=parent=target=None
 try:
  source,parent,target,hashes=private_verification_copy(authority,bundle,names)
  copy_root=Path(a.STORAGE)/(op+'.verification')/bundle.name
  # The privileged verifier sees only the root-private descriptor-safe copy.
  # It never opens a service-writable bundle pathname as root.
  manifest=c.parse((copy_root/'manifest.json').read_bytes());w.require(manifest['versions']==approved_versions,'observer_application_inventory_changed');attestation_fd,attestation_raw=store.open_attestation(op,ticket['attestation_sha256'])
  try:reference=c.parse(attestation_raw)
  finally:b.close(attestation_fd)
  members=reference['release_reference']['members'];w.require(len(members)==36 and manifest['release_files']=={r['path']:r['sha256'] for r in members} and manifest['commit']==reference['reference']['commit'],'observer_release_reference_changed');expectation=c.canonical({'bundle':bundle.name,'commit':manifest['commit'],'artifact_sha256':hashes,'maximum_uncompressed_tar_bytes':sum(r['size_bytes'] for r in members)+4096*36+65536});b.charge('metadata',len(expectation));expectation_fd=b.open('expectation.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
  try:w.require(os.write(expectation_fd,expectation)==len(expectation),'verify_expectation_short_write');os.fsync(expectation_fd)
  finally:b.close(expectation_fd)
  os.fsync(parent);verification=isolated_verify.run(authority,copy_root);verified_at=w.now().isoformat()
  w.require(set(os.listdir(source))==names and {name:artifact_hash(b,source,name) for name in sorted(names)}==hashes,'observer_bundle_changed_during_verify')
  reopened=directories.open_directory(bundle)
  try:w.require((os.fstat(reopened).st_dev,os.fstat(reopened).st_ino)==(os.fstat(source).st_dev,os.fstat(source).st_ino),'observer_bundle_directory_replaced')
  finally:os.close(reopened)
 finally:
  for fd in (source,parent,target):
   if fd is not None:b.close(fd)
 proof={'format':'sysethic-root-captured-evidence-v1','operation_id':op,'source':dict(w.PRODUCTION),'backup_started_at_utc':start['backup_started_at_utc'],'capture_completed_at_utc':end,'boot_id':boot,'unit':w.CAPTURE_UNIT,'pid':runtime['pid'],'invocation_id':runtime['invocation_id'],'bundle_id':bundle.name,'artifact_sha256':hashes,'journal_rows':rows,'verification':verification,'local_verified_at_utc':verified_at,'transport_execution_authorized':False,'source_service_invocation_id':authority.auth['service_invocation_id'],'attestation_sha256':ticket['attestation_sha256'],'reference_sha256':ticket['reference_sha256'],'application_versions':manifest['versions'],'release_files':manifest['release_files'],'operation_budget':{'started_monotonic_ns':ticket['budget_started_monotonic_ns'],'deadline_monotonic_ns':b.deadline_ns,'used':{k:b.used[k] for k in ('metadata','content','directories','namespace','tracked','symlinks')}}}
 authority.context(authority.auth,proof);q.validate(proof);return proof
