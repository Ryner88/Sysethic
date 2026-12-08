"""Fixed-path broker/worker startup handoff. No issuer, publisher or unit starter.
An approved launcher supplies authenticated code and a preexisting root Workflow.
This module cannot create capture authority, select a deployment or transport.
"""
import array,os,re,socket,stat,struct,select
from pathlib import Path
import attestation_core as c
import attestation_integration as authority
import capture_session as session
from operation_budget import OperationBudget
from managed_bus import Manager,release as release_manager

BROKER='saaoe-qualification-broker.service'
SOCKET_ROOT='/run/saaoe-qualification-gate1-v1'
SOCKET_LEAF='control.sock'
MAX_FRAME=16384

def _operation(op):c.require(type(op) is str and re.fullmatch('[a-f0-9]{32}',op),'startup_operation')
def _peer(connection):
 c.require(connection.family==socket.AF_UNIX and connection.type&0xf==socket.SOCK_SEQPACKET,'startup_socket_type')
 return struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
def send(connection,record,budget,fd=None):
 raw=c.canonical(record);c.require(0<len(raw)<=MAX_FRAME,'startup_frame_size');budget.charge('metadata',len(raw));rights=[] if fd is None else [(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))]
 c.require(connection.sendmsg([raw],rights)==len(raw),'startup_send_uncertain')
def receive(connection,budget,*,rights):
 budget.charge('metadata',MAX_FRAME+1);raw,anc,flags,_=connection.recvmsg(MAX_FRAME+1,socket.CMSG_SPACE(8*array.array('i').itemsize),socket.MSG_CMSG_CLOEXEC);fds=[];reserved=False;unknown=False
 try:
  for level,kind,data in anc:
   if (level,kind)==(socket.SOL_SOCKET,socket.SCM_RIGHTS):
    values=array.array('i');values.frombytes(data[:len(data)//values.itemsize*values.itemsize]);fds.extend(values)
   else:unknown=True
  budget.charge('fds',len(fds));reserved=True;c.require(not unknown and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) and 0<len(raw)<=MAX_FRAME and len(fds)==rights,'startup_frame_or_descriptors');record=c.parse(raw)
  return record,fds
 except BaseException:
  for fd in fds:os.close(fd)
  if reserved:budget._counts['fds']-=len(fds)
  budget.abort();raise

def broker_identity(connection,budget):
 """PID1 + peer + held pidfd, not a name/environment supplied by the worker."""
 peer=_peer(connection);pid,uid,gid=peer;c.require(pid>1 and (uid,gid)==(0,0),'startup_broker_peer');return _broker_pid(pid,budget)

def _broker_pid(pid,budget):
 budget.charge('fds',1)
 try:pidfd=os.pidfd_open(pid)
 except BaseException:budget._counts['fds']-=1;raise
 try:
  manager=Manager(budget);poll=select.poll();poll.register(pidfd,select.POLLIN);c.require(not poll.poll(0),'startup_broker_exited')
  info=manager.proc(os.getpid(),'fdinfo/'+str(pidfd));match=re.search(rb'^Pid:\s*(\d+)$',info,re.M);c.require(match and int(match[1])==pid,'startup_broker_pidfd')
  owner=manager.owner();path=manager.scalar(manager.call(owner,'/org/freedesktop/systemd1','org.freedesktop.systemd1.Manager','GetUnitByPID','u',str(pid)),'o');c.require(type(path) is str and re.fullmatch('/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+',path),'startup_broker_unit_path');ui='org.freedesktop.systemd1.Unit';si='org.freedesktop.systemd1.Service'
  for name,value in {'Id':BROKER}.items():c.require(manager.prop(owner,path,ui,name,'s')==value,'startup_broker_unit')
  for name,value in {'User':'root','Group':'root','ProtectSystem':'strict','Restart':'no','KillMode':'control-group','NotifyAccess':'none'}.items():c.require(manager.prop(owner,path,si,name,'s')==value,'startup_broker_profile')
  c.require(manager.prop(owner,path,si,'MainPID','u')==pid and manager.prop(owner,path,ui,'ActiveState','s') in {'active','activating'},'startup_broker_main_pid')
  c.require(manager.prop(owner,path,si,'NoNewPrivileges','b') is True and manager.prop(owner,path,si,'CapabilityBoundingSet','t')==0 and manager.prop(owner,path,si,'AmbientCapabilities','t')==0,'startup_broker_privilege')
  c.require(set(manager.prop(owner,path,si,'ReadWritePaths','as'))=={authority.STORAGE,SOCKET_ROOT},'startup_broker_write_paths')
  group='/system.slice/'+BROKER;c.require(manager.prop(owner,path,si,'ControlGroup','s')==group and manager.proc(pid,'cgroup').decode()=='0::'+group+'\n','startup_broker_cgroup')
  invocation=manager.prop(owner,path,ui,'InvocationID','ay');c.require(type(invocation) is list and len(invocation)==16 and any(invocation),'startup_broker_invocation')
  c.require(manager.owner()==owner and not poll.poll(0),'startup_broker_changed');return {'pid':pid,'invocation_id':bytes(invocation).hex()}
 finally:budget.close(pidfd)

class Endpoint:
 """Hold the exact root-owned directory and socket; never unlink or replace."""
 def __init__(self,budget):
  c.require(type(budget) is OperationBudget,'startup_budget');self.b=budget;self.chain=c.open_root(SOCKET_ROOT,budget);self.fd=self.chain[-1][2];self.closed=False;self.socket_identity=None
  try:
   for _,_,fd,_ in self.chain:
    st=os.fstat(fd);budget.st();c.require(st.st_uid==0 and not st.st_mode&0o022,'startup_endpoint_ancestor')
   st=os.fstat(self.fd);c.require((st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,987,0o750),'startup_endpoint_directory')
   for _,_,fd,_ in self.chain:budget.charge('metadata',4096);c.require(not any(n.startswith('system.posix_acl_') for n in os.listxattr(fd)),'startup_endpoint_acl')
   self.check()
  except BaseException:self.close();raise
 def check(self):
  self.b.check();c.check_lineage(self.chain,self.b)
  if self.socket_identity is not None:
   self.b.st();st=os.stat(SOCKET_LEAF,dir_fd=self.fd,follow_symlinks=False);c.require((st.st_dev,st.st_ino,st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==self.socket_identity and stat.S_ISSOCK(st.st_mode),'startup_socket_substitution')
 def socket_stat(self):
  if self.socket_identity is not None:self.check();return
  self.b.st();st=os.stat(SOCKET_LEAF,dir_fd=self.fd,follow_symlinks=False);c.require(stat.S_ISSOCK(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,987,0o660),'startup_socket_owner_mode');self.socket_identity=(st.st_dev,st.st_ino,st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))
 def connect(self):
  self.socket_stat();self.check();self.b.charge('fds',1);connection=None
  try:
   connection=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);connection.settimeout(30);connection.connect('/proc/self/fd/'+str(self.fd)+'/'+SOCKET_LEAF);self.check();return connection
  except BaseException:
   if connection is not None:connection.close()
   self.b._counts['fds']-=1;raise
 def listen(self):
  self.check();c.require(os.geteuid()==os.getegid()==0,'startup_root_listener');self.b.charge('fds',1);listener=None
  try:
   listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);listener.bind('/proc/self/fd/'+str(self.fd)+'/'+SOCKET_LEAF);os.chmod(SOCKET_LEAF,0o660,dir_fd=self.fd,follow_symlinks=False);os.chown(SOCKET_LEAF,0,987,dir_fd=self.fd,follow_symlinks=False);self.socket_stat();listener.listen(1);listener.settimeout(5);self.check();return listener
  except BaseException:
   if listener is not None:listener.close()
   self.b._counts['fds']-=1;raise
 def close(self):
  if not self.closed:
   for _,_,fd,_ in reversed(self.chain):self.b.close(fd)
   self.closed=True

def store_ticket(coordinator,raw):
 """Persist one immutable root-private ticket in the existing fixed store."""
 store=coordinator.workflow.store;budget=coordinator.b;store.check();c.require(raw==c.canonical(coordinator.ticket) and len(raw)<=16384,'startup_ticket_binding');name=budget.operation_id+'.capture-ticket.json';budget.charge('metadata',len(raw));fd=budget.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=store.fd)
 try:c.require(os.write(fd,raw)==len(raw),'startup_ticket_short_write');os.fsync(fd)
 finally:budget.close(fd)
 os.fsync(store.fd);store.check();readonly=budget.open(name,c.F,dir_fd=store.fd)
 try:
  data,sig=c.readonly_bytes(readonly,budget,uid=0,gid=0);c.require(data==raw and c.signature(os.stat(name,dir_fd=store.fd,follow_symlinks=False))==sig,'startup_ticket_publication_uncertain');return readonly
 except BaseException:budget.close(readonly);raise

def worker(operation,schema,*,startup_accounting=None,budget=None):
 """Use only the fixed endpoint; ticket authority comes exclusively from root FD."""
 _operation(operation)
 if budget is None:budget=session.worker_budget(operation)
 c.require(type(budget) is OperationBudget and budget.operation_id==operation,'startup_budget_binding')
 if startup_accounting is not None:
  c.require(type(startup_accounting) is dict and set(startup_accounting)=={'metadata','directories','fds_peak'},'startup_accounting')
  for key in ('metadata','directories','fds_peak'):c.require(type(startup_accounting[key]) is int and startup_accounting[key]>=0,'startup_accounting')
  c.require(startup_accounting['metadata']<=20*1024*1024 and startup_accounting['directories']<=64 and startup_accounting['fds_peak']<=16,'startup_accounting_bound');budget.charge('metadata',startup_accounting['metadata']);budget.charge('directories',startup_accounting['directories']);budget.peak_fds=max(budget.peak_fds,startup_accounting['fds_peak'])
 endpoint=Endpoint(budget);first=None;ticketfd=None;active=False;broker=None
 try:
  first=endpoint.connect();broker=broker_identity(first,budget);frame,fds=receive(first,budget,rights=1);ticketfd=fds[0]
  c.require(type(frame) is dict and set(frame)=={'format','operation_id','ticket_sha256'} and frame['format']=='sysethic-startup-ticket-v1' and frame['operation_id']==operation and type(frame['ticket_sha256']) is str and re.fullmatch('[a-f0-9]{64}',frame['ticket_sha256']),'startup_ticket_frame')
  def connection(phase):
   nonlocal first,active
   if phase=='preflight':c.require(first is not None and not active,'startup_connection_reuse');q=first;first=None;active=True
   else:
    c.require(phase=='postcapture' and active,'startup_phase_order');q=endpoint.connect()
    try:c.require(broker_identity(q,budget)==broker,'startup_broker_restarted')
    except BaseException:q.close();budget._counts['fds']-=1;raise
   # WorkerSession owns and charges the returned socket until it closes it.
   budget._counts['fds']-=1;return q
  capture=session.WorkerSession(ticketfd,frame['ticket_sha256'],budget,schema,connection);budget.close(ticketfd);ticketfd=None;result=capture.run();endpoint.check();return result
 except BaseException:budget.abort();raise
 finally:
  if ticketfd is not None:budget.close(ticketfd)
  if first is not None:first.close();budget._counts['fds']-=1
  endpoint.close();release_manager(budget)

def serve(workflow,listener,capture_digest,phase_digests):
 """Root PID1 broker serves one capture only. No grants, units or snapshots issued."""
 coordinator=session.RootCoordinator(workflow);budget=coordinator.b;connection=None;ticketfd=None
 try:
  c.require(os.geteuid()==os.getegid()==0,'startup_root_broker');_broker_pid(os.getpid(),budget)
  budget.charge('fds',1)
  try:connection,_=listener.accept()
  except BaseException:budget._counts['fds']-=1;raise
  raw=coordinator.prepare(connection,capture_digest,phase_digests);ticketfd=store_ticket(coordinator,raw);send(connection,{'format':'sysethic-startup-ticket-v1','operation_id':budget.operation_id,'ticket_sha256':c.sha(raw)},budget,ticketfd);budget.close(ticketfd);ticketfd=None
  coordinator.deliver(connection,'preflight');connection.close();connection=None;budget._counts['fds']-=1
  budget.charge('fds',1)
  try:connection,_=listener.accept()
  except BaseException:budget._counts['fds']-=1;raise
  coordinator.deliver(connection,'postcapture')
  return {'operation_id':budget.operation_id,'state':'CAPTURE_DELIVERY_COMPLETE_WORKER_EXIT_AND_JOURNAL_ACCEPTANCE_REQUIRED','transport_authorized':False}
 except BaseException:budget.abort();workflow.failed=True;raise
 finally:
  if ticketfd is not None:budget.close(ticketfd)
  if connection is not None:connection.close();budget._counts['fds']-=1
  coordinator.close()


def listen(budget):
 # A bound kernel socket retains its identity without keeping all directory FDs
 # during D-Bus authentication. Clients independently hold/check the root path.
 endpoint=Endpoint(budget)
 try:return endpoint.listen()
 finally:endpoint.close()
