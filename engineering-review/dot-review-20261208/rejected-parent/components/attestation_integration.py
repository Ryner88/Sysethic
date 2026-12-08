"""Root-only authority state machine; no production CLI and no dispatcher start.
Publication and delivery use distinct externally approved authorization digests.
"""
import array,contextlib,datetime,fcntl,hashlib,importlib.util,json,os,re,socket,stat,struct,sys
from functools import wraps
from pathlib import Path
import attestation_core as c
import supplemental_namespace
from operation_budget import OperationBudget
from managed_bus import Manager
import privileged_dispatcher as legacy
import deployment_identity as location
STORAGE='/var/lib/saaoe-helper-rollbacks/coordinated-deployment-attestations-v1'
ROOT_UID=0;ROOT_GID=0
SCOPES={'publish-attestation-only','deliver-preflight-only','deliver-postcapture-only','capture-with-existing-attestation-only'}
AUTH_FIELDS={'format','operation_id','scope','issued_at_utc','expires_at_utc','attestation_sha256','reference_sha256','policy_sha256','nonce','caller','capture_authorization'}
CALLER_FIELDS={'pid','uid','gid','start_ticks','unit','invocation_id','cgroup','job_id','job_path'}

def utc(value):
 c.require(type(value) is str and len(value)<=40,'authorization_time');t=datetime.datetime.fromisoformat(value.replace('Z','+00:00'));c.require(t.tzinfo is not None and t.utcoffset()==datetime.timedelta(0),'authorization_utc');return t

def authorization(raw,expected_digest,op,scope,clock):
 c.require(c.sha(raw)==expected_digest,'authorization_digest');d=c.parse(raw);c.require(type(d) is dict and set(d)==AUTH_FIELDS,'authorization_schema');c.require(d['format']=='sysethic-attestation-authorization-v1' and d['operation_id']==op and d['scope']==scope and scope in SCOPES,'authorization_scope_or_operation')
 for key in ('attestation_sha256','reference_sha256','policy_sha256','nonce'):c.require(type(d[key]) is str and re.fullmatch('[a-f0-9]{64}',d[key]),'authorization_hash')
 start,end=utc(d['issued_at_utc']),utc(d['expires_at_utc']);now=clock();c.require(start<=now<=end and 0<(end-start).total_seconds()<=300,'authorization_expired_or_unbounded')
 caller=d['caller'];c.require(type(caller) is dict and set(caller)==CALLER_FIELDS,'caller_schema')
 for key in ('pid','uid','gid','start_ticks','job_id'):c.require(type(caller[key]) is int and caller[key]>=0,'caller_number')
 c.require(caller['uid']==996 and caller['gid']==987 and caller['pid']>1 and caller['start_ticks']>0,'service_identity')
 c.require(re.fullmatch('[a-f0-9]{32}',caller['invocation_id']) and caller['unit']=='saaoe-qualification-capture.service','unit_allowlist')
 c.require(caller['cgroup']=='/system.slice/'+caller['unit'] and caller['job_path']==('/' if caller['job_id']==0 else '/org/freedesktop/systemd1/job/'+str(caller['job_id'])),'unit_cgroup_or_job')
 if scope!='capture-with-existing-attestation-only':c.require(d['capture_authorization'] is None,'scope_privilege_expansion')
 else:c.require(type(d['capture_authorization']) is dict,'capture_authorization_required')
 return d

class FixedStore:
 """No publication-root argument; storage is fixed installation configuration."""
 def __init__(self,budget):
  c.require(type(budget) is OperationBudget,'authoritative_budget_required');self.b=budget;self.lineage=self._open_installation_root();self.fd=self.lineage[-1][2];self.initial=self.b.sig(self.fd);self.closed=False
  try:
   # One root owner for the complete operation. A crash/restart is uncertain,
   # never a fresh budget. This record grants NO publication/capture authority.
   raw=c.canonical({'operation_id':self.b.operation_id,'owner_pid':os.getpid(),'state':'OPERATION_BUDGET_OWNER_CLAIMED_NO_RESTART','metadata_ceiling':320*1024*1024,'content_ceiling':2304*1024*1024})
   self.b.charge('metadata',len(raw));owner=self.b.open(self.b.operation_id+'.budget-owner.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.fd)
   try:c.require(os.write(owner,raw)==len(raw),'owner_claim_short_write');os.fsync(owner)
   finally:self.b.close(owner)
   os.fsync(self.fd)
  except BaseException:self.close();self.b.abort();raise
 def _open_installation_root(self):
  c.require(os.geteuid()==0,'root_publisher_required');chain=c.open_root(STORAGE,self.b)
  try:
   mount=self.b.mount(chain[0][2])
   for _,_,fd,_ in chain:
    s=os.fstat(fd);self.b.st();c.require((s.st_uid,s.st_gid)==(ROOT_UID,ROOT_GID) and not s.st_mode&0o022,'storage_ancestor_trust');c.require(self.b.mount(fd)==mount,'storage_mount_transition');self.b.charge('metadata',4096);c.require(not any(x in os.listxattr(fd) for x in ('system.posix_acl_access','system.posix_acl_default')),'storage_acl')
   c.trusted_directory(chain[-1][2],uid=ROOT_UID,gid=ROOT_GID);return chain
  except BaseException:
   for _,_,fd,_ in reversed(chain):self.b.close(fd)
   raise
 def check(self):
  c.require(not self.closed,'store_closed');self.b.check();c.check_lineage(self.lineage,self.b);c.require(self.b.sig(self.fd)[:5]==self.initial[:5],'storage_substitution');c.trusted_directory(self.fd,uid=ROOT_UID,gid=ROOT_GID)
 def close(self):
  if not self.closed:
   for _,_,fd,_ in reversed(self.lineage):self.b.close(fd)
   self.closed=True
 def _op(self,op):c.require(op==self.b.operation_id and re.fullmatch('[a-f0-9]{32}',op),'operation_context')
 def _read(self,name,limit=65536):
  self.check();c.require('/' not in name and name not in ('.','..'),'store_leaf');fd=self.b.open(name,c.F,dir_fd=self.fd)
  try:
   s=os.fstat(fd);self.b.st();c.require(stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid)==(ROOT_UID,ROOT_GID) and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_size<=limit,'authorization_metadata');self.b.charge('metadata',limit+1);raw=os.read(fd,limit+1);c.require(len(raw)==s.st_size and c.signature(os.fstat(fd))==c.signature(s),'authorization_mutation');self.b.st();c.require(c.signature(os.stat(name,dir_fd=self.fd,follow_symlinks=False))==c.signature(s),'authorization_replacement');return raw
  finally:self.b.close(fd)
 def load(self,op,scope,digest,clock):
  self._op(op);c.require(scope in SCOPES,'scope');return authorization(self._read(op+'.'+scope+'.authorization.json'),digest,op,scope,clock)
 def claim(self,op,scope,record):
  self._op(op);self.check();c.require(scope in SCOPES,'scope');name=op+'.'+scope+'.consumed.json';raw=c.canonical(record);self.b.charge('metadata',len(raw));fd=self.b.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.fd)
  try:
   c.require(os.write(fd,raw)==len(raw),'claim_short_write');os.fsync(fd)
  finally:self.b.close(fd)
  os.fsync(self.fd);self.check() # occupied/uncertain claims are NEVER reset
 def assert_unreserved(self,stage):
  self.check();self.b.st()
  try:os.stat(self.b.operation_id+'.'+stage+'.budget-reserved.json',dir_fd=self.fd,follow_symlinks=False)
  except FileNotFoundError:return
  raise c.Reject('durable_stage_already_reserved_no_retry')
 def reserve_stage(self,stage):
  c.require(stage in {'publication','capture','delivery-preflight','delivery-postcapture'},'stage_name');self.check();name=self.b.operation_id+'.'+stage+'.budget-reserved.json'
  raw=c.canonical({'operation_id':self.b.operation_id,'stage':stage,'metadata_ceiling':16*1024*1024,'worker_metadata_ceiling':160*1024*1024 if stage.startswith('delivery-') else 0,'worker_content_ceiling':1024*1024*1024 if stage.startswith('delivery-') else 0,'state':'NO_REFUND_NO_RETRY'})
  fd=self.b.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.fd)
  try:c.require(os.write(fd,raw)==len(raw),'budget_reservation_short_write');os.fsync(fd)
  finally:self.b.close(fd)
  os.fsync(self.fd);self.b.charge('metadata',len(raw))
 def complete(self,op,scope,record):
  self._op(op);self.check();c.require(scope in SCOPES,'scope');raw=c.canonical(record);self.b.charge('metadata',len(raw));fd=self.b.open(op+'.'+scope+'.complete.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,dir_fd=self.fd)
  try:c.require(os.write(fd,raw)==len(raw),'completion_short_write');os.fsync(fd)
  finally:self.b.close(fd)
  os.fsync(self.fd);self.check()
 def publication_ready(self,op,digest):
  self._op(op);record=c.parse(self._read(op+'.publish-attestation-only.complete.json'))
  c.require(record=={'operation_id':op,'attestation_sha256':digest,'state':'DURABLE_PUBLICATION_VERIFIED'},'publication_incomplete_or_uncertain')
 def open_attestation(self,op,digest):
  self._op(op);self.check();self.publication_ready(op,digest);d=self.b.open(op,c.D,dir_fd=self.fd)
  try:
   c.trusted_directory(d,uid=ROOT_UID,gid=ROOT_GID);c.require(self.b.mount(d)==self.b.mount(self.fd),'attestation_mount');fd=self.b.open('attestation.json',c.F,dir_fd=d)
   try:
    raw,identity=c.readonly_bytes(fd,self.b,uid=ROOT_UID,gid=ROOT_GID);c.require(c.sha(raw)==digest,'published_digest');self.b.st();c.require(c.signature(os.stat('attestation.json',dir_fd=d,follow_symlinks=False))==identity,'published_substitution');return fd,raw
   except BaseException:self.b.close(fd);raise
  finally:self.b.close(d)

def root_stage(name):
 def decorate(function):
  @wraps(function)
  def run(self,*args,**kwargs):
   stage=name
   if name=='delivery':stage+='-'+(kwargs.get('phase') or args[3])
   with self.b.root_stage(stage):
    # The first stage includes owner/store startup reads in its ceiling.
    # Persisted reservations forbid a second allocation after process restart.
    self.store.assert_unreserved(stage)
    op=args[1] if name=='delivery' else args[0]
    digest=args[2] if name=='delivery' else args[1]
    scope={'publication':'publish-attestation-only','capture':'capture-with-existing-attestation-only'}.get(name,'deliver-'+stage.removeprefix('delivery-')+'-only')
    preauth=self.store.load(op,scope,digest,self.clock)
    if name=='delivery':
     connection=args[0];peer=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));self.b.charge('fds',1)
     try:pidfd=os.pidfd_open(peer[0])
     except BaseException:self.b._counts['fds']-=1;raise
     try:Manager(self.b).verify(peer,preauth['caller'],pidfd)
     finally:self.b.close(pidfd)
    # No reservation or single-use grant is consumed by an unauthenticated peer.
    self.store.reserve_stage(stage)
    return function(self,*args,**kwargs)
  return run
 return decorate

class Workflow:
 """All relevant local stages share the exact owner instance. No runtime start."""
 def __init__(self,store,schema,*,clock=None):
  self.store=store;self.b=store.b;self.schema=schema;self.clock=clock or (lambda:datetime.datetime.now(datetime.timezone.utc));self.failed=False
 def _guard(self):c.require(not self.failed,'operation_failed');self.b.check()
 def _document(self,raw,auth):
  return c.validate(raw,self.schema,expected_digest=auth['attestation_sha256'],expected_operation=auth['operation_id'],approved_reference_digest=auth['reference_sha256'],approved_policy_digest=auth['policy_sha256'])
 @root_stage('publication')
 def publish(self,op,authorization_digest,raw):
  self._guard()
  try:
   auth=self.store.load(op,'publish-attestation-only',authorization_digest,self.clock);self._document(raw,auth);self.store.claim(op,'publish-attestation-only',{'operation_id':op,'authorization_sha256':authorization_digest,'attestation_sha256':c.sha(raw),'state':'PUBLICATION_CLAIMED_NO_RETRY'})
   self.store.check();c.require(self.clock()<=utc(auth['expires_at_utc']),'publication_expired');result=c._publish_at_trusted_fd(self.store.fd,op,raw,budget=self.b,uid=ROOT_UID,gid=ROOT_GID);self.store.check();c.require(self.clock()<=utc(auth['expires_at_utc']),'publication_expired');self.store.complete(op,'publish-attestation-only',{'operation_id':op,'attestation_sha256':c.sha(raw),'state':'DURABLE_PUBLICATION_VERIFIED'});return result
  except BaseException:self.failed=True;self.b.abort();raise
 @root_stage('capture')
 def capture_preflight(self,op,authorization_digest):
  self._guard()
  try:
   auth=self.store.load(op,'capture-with-existing-attestation-only',authorization_digest,self.clock);v2=legacy.authorization(auth['capture_authorization'],clock=self.clock);c.require(v2['operation_id']==op,'capture_operation');verified=utc(v2['source_binding_verified_at_utc']);c.require(0<=(self.clock()-verified).total_seconds()<=60,'capture_source_stale')
   fd,raw=self.store.open_attestation(op,auth['attestation_sha256'])
   try:
    doc=self._document(raw,auth)
    c.require(v2['service_invocation_id']==doc['deployment']['source_service_invocation_id'],'source_service_invocation_mismatch')
    location.APPROVED_LOCATION.declared(doc['deployment']['root']);location.APPROVED_LOCATION.inspect(self.b)
   finally:self.b.close(fd)
   self.store.claim(op,'capture-with-existing-attestation-only',{'operation_id':op,'attestation_sha256':auth['attestation_sha256'],'reference_sha256':auth['reference_sha256'],'authorization_sha256':authorization_digest,'state':'CAPTURE_PREFLIGHT_CONSUMED_NOT_TRANSPORT_AUTHORIZED'})
   return {'operation_id':op,'authorization_v2':v2,'attestation_sha256':auth['attestation_sha256'],'transport_authorized':False}
  except BaseException:self.failed=True;self.b.abort();raise
 @root_stage('delivery')
 def deliver(self,connection,op,authorization_digest,phase):
  self._guard();c.require(phase in {'preflight','postcapture'},'delivery_phase');scope='deliver-'+phase+'-only';fd=None;pidfd=None
  try:
   auth=self.store.load(op,scope,authorization_digest,self.clock);expected=auth['caller'];peer=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));c.require(connection.family==socket.AF_UNIX and connection.type&0xf==socket.SOCK_SEQPACKET,'socket_type');self.b.charge('fds',1)
   try:pidfd=os.pidfd_open(peer[0])
   except BaseException:self.b._counts['fds']-=1;raise
   manager=Manager(self.b);manager.verify(peer,expected,pidfd);connection.settimeout(5);self.b.charge('metadata',1024);request,anc,flags,_=connection.recvmsg(1024,0)
   c.require(not anc and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC),'request_framing');c.require(c.parse(request)=={'operation_id':op,'authorization_sha256':authorization_digest,'nonce':auth['nonce']},'delivery_request')
   fd,raw=self.store.open_attestation(op,auth['attestation_sha256']);self._document(raw,auth);manager.verify(peer,expected,pidfd)
   # A durable full-session reservation precedes delivery. It cannot be refunded
   # or reused after restart/send uncertainty. Worker limits are fixed, not requested.
   c.require(self.clock()<=utc(auth['expires_at_utc']),'delivery_expired');self.store.claim(op,scope,{'operation_id':op,'attestation_sha256':auth['attestation_sha256'],'authorization_sha256':authorization_digest,'unit':expected['unit'],'invocation_id':expected['invocation_id'],'phase':phase,'reserved_metadata_bytes':160*1024*1024,'reserved_content_bytes':1024*1024*1024,'state':'DELIVERY_RESERVED_NO_RETRY'})
   self.b.charge('metadata',len(c.canonical(auth)));c.require(connection.sendmsg([c.canonical({'format':'attestation-delivery-v2','operation_id':op,'authorization_sha256':authorization_digest,'attestation_sha256':auth['attestation_sha256'],'reference_sha256':auth['reference_sha256'],'policy_sha256':auth['policy_sha256'],'issued_at_utc':auth['issued_at_utc'],'expires_at_utc':auth['expires_at_utc'],'phase':phase,'nonce':auth['nonce']})],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))])>0,'delivery_uncertain')
   return {'operation_id':op,'invocation_id':expected['invocation_id'],'unit':expected['unit'],'phase':phase,'authorization_sha256':authorization_digest,'journal_identity_source':'PID1_DBUS_AND_KERNEL_PEER'}
  except BaseException:self.failed=True;self.b.abort();raise
  finally:
   if fd is not None:self.b.close(fd)
   if pidfd is not None:self.b.close(pidfd)

class Consumer:
 """Read-only side. No store/publisher reference or root selection capability.
 Expected grant comes from root-issued systemd credential delivery, NEVER env.
 Its production bootstrap/accessibility is subject to separate sandbox rehearsal.
 """
 def __init__(self,budget,schema,expected_grant,*,clock=None):
  c.require(type(budget) is OperationBudget,'authoritative_budget_required');self.b=budget;self.schema=schema;self.expected=expected_grant;self.clock=clock or (lambda:datetime.datetime.now(datetime.timezone.utc));self.ran=False
 def run(self,connection,*,deployment_root,link_policy,descriptor_sink=None):
  c.require(descriptor_sink is None or callable(descriptor_sink),'descriptor_sink_type');c.require(not self.ran,'consumer_single_use');self.ran=True;fds=[];fds_reserved=False
  try:
   e=self.expected;c.require(e['operation_id']==self.b.operation_id and e['phase'] in {'preflight','postcapture'},'consumer_binding');peer=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));c.require(peer[1]==ROOT_UID,'broker_credentials');c.require(connection.family==socket.AF_UNIX and connection.type&0xf==socket.SOCK_SEQPACKET,'consumer_socket');connection.settimeout(5)
   with self.b.session(e['phase']):
    request=c.canonical({'operation_id':e['operation_id'],'authorization_sha256':e['authorization_sha256'],'nonce':e['nonce']});c.require(len(request)<=1024 and connection.send(request)==len(request),'consumer_request');self.b.charge('metadata',2048)
    raw,anc,flags,_=connection.recvmsg(2048,socket.CMSG_SPACE(8*array.array('i').itemsize),socket.MSG_CMSG_CLOEXEC)
    unknown=False
    for level,kind,data in anc:
     if (level,kind)==(socket.SOL_SOCKET,socket.SCM_RIGHTS):
      items=array.array('i');items.frombytes(data[:len(data)//items.itemsize*items.itemsize]);fds.extend(items)
     else:unknown=True
    self.b.charge('fds',len(fds));fds_reserved=True;c.require(not unknown and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) and len(fds)==1,'consumer_descriptors');response=c.parse(raw);c.require(response=={'format':'attestation-delivery-v2',**e},'consumer_grant_substitution');c.require(utc(e['issued_at_utc'])<=self.clock()<=utc(e['expires_at_utc']),'consumer_expired')
    content,_=c.readonly_bytes(fds[0],self.b,uid=ROOT_UID,gid=ROOT_GID);doc=c.validate(content,self.schema,expected_digest=e['attestation_sha256'],expected_operation=e['operation_id'],approved_reference_digest=e['reference_sha256'],approved_policy_digest=e['policy_sha256']);location.APPROVED_LOCATION.requested(deployment_root,doc);result=c.Verifier(deployment_root,doc['records'],link_policy=link_policy,budget=self.b,expected_location=location.APPROVED_LOCATION,data_link_policy=supplemental_namespace.for_authenticated_document(doc)).verify();c.require(self.clock()<=utc(e['expires_at_utc']),'consumer_expired_after_verification')
    if descriptor_sink is not None:descriptor_sink(fds[0],doc,result)
    return result
  except BaseException:self.b.abort();raise
  finally:
   for fd in fds:
    os.close(fd)
   if fds_reserved:self.b._counts['fds']-=len(fds)
