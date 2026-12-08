"""Read-only PID1 D-Bus provenance adapter. No unit start/load/property mutations.
No process environment or worker-supplied unit name is consulted.
"""
import hashlib,json,os,re,select,stat,subprocess,time
import attestation_core as c
BUS='/usr/bin/busctl';BUS_SHA='55de316380235403dee2a22a24d1cd6106b461d967b857c9d25ffb80f41f2dc2'
ENV={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','SYSTEMD_PAGER':'cat','SYSTEMD_COLORS':'0'}
class Manager:
 def __init__(self,budget):self.b=budget
 def query(self,args):
  self.b.check()
  for p in ('/run','/run/dbus','/run/dbus/system_bus_socket'):
   self.b.st();info=os.lstat(p);c.require(info.st_uid==0 and (stat.S_ISSOCK(info.st_mode) if p.endswith('system_bus_socket') else stat.S_ISDIR(info.st_mode) and not info.st_mode&0o022) and not stat.S_ISLNK(info.st_mode),'system_bus_path_trust')
  for p in ('/','/usr','/usr/bin',BUS):
   self.b.st();s=os.lstat(p);c.require(s.st_uid==s.st_gid==0 and not s.st_mode&0o022 and not stat.S_ISLNK(s.st_mode),'busctl_trust')
  fd=self.b.open(BUS,c.F)
  try:
   before=self.b.sig(fd);h=hashlib.sha256()
   while True:
    self.b.charge('metadata',65536);part=os.read(fd,65536)
    if not part:break
    h.update(part)
   c.require(h.hexdigest()==BUS_SHA and self.b.sig(fd)==before,'busctl_pin')
   # Execute the held verified executable; pass_fds prevents pathname substitution.
   self.b.charge('fds',4);self.b.peak_fds=max(self.b.peak_fds,self.b.used['fds'])
   try:p=subprocess.Popen(['/proc/self/fd/'+str(fd),'--address=unix:path=/run/dbus/system_bus_socket','--json=short','--no-pager','--auto-start=no','--timeout=2',*args],executable='/proc/self/fd/'+str(fd),pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,cwd='/',start_new_session=True)
   except BaseException:self.b._counts['fds']-=4;raise
   try:
    raw=bytearray();deadline=time.monotonic()+3
    while True:
     self.b.check();remain=deadline-time.monotonic();c.require(remain>0,'manager_timeout');ready,_,_=select.select([p.stdout],[],[],remain);c.require(ready,'manager_timeout');self.b.charge('metadata',4096);part=os.read(p.stdout.fileno(),4096)
     if not part:break
     raw.extend(part);c.require(len(raw)<=16384,'manager_output')
    c.require(p.wait(timeout=max(.01,deadline-time.monotonic()))==0,'manager_query');return c.parse(bytes(raw))
   finally:
    if p.poll() is None:p.kill();p.wait(timeout=3)
    p.stdout.close();self.b._counts['fds']-=4
  finally:self.b.close(fd)
 def call(self,dest,path,interface,method,signature='',*values):return self.query(['call',dest,path,interface,method,*([signature,*values] if signature else [])])
 def scalar(self,reply,t):c.require(type(reply) is dict and set(reply)=={'type','data'} and reply['type']==t and type(reply['data']) is list and len(reply['data'])==1,'manager_reply');return reply['data'][0]
 def owner(self):
  d='org.freedesktop.DBus';p='/org/freedesktop/DBus'
  owner=self.scalar(self.call(d,p,d,'GetNameOwner','s','org.freedesktop.systemd1'),'s');c.require(re.fullmatch(r':\d+\.\d+',owner) is not None,'manager_owner')
  c.require(self.scalar(self.call(d,p,d,'GetConnectionUnixUser','s',owner),'u')==0 and self.scalar(self.call(d,p,d,'GetConnectionUnixProcessID','s',owner),'u')==1,'manager_not_pid1');return owner
 def prop(self,owner,path,interface,name,t):return self.scalar(self.query(['get-property',owner,path,interface,name]),t)
 def proc(self,pid,name,limit=8192):
  fd=self.b.open('/proc/'+str(pid)+'/'+name,c.F)
  try:self.b.charge('metadata',limit);raw=os.read(fd,limit);c.require(len(raw)<limit,'proc_bound');return raw
  finally:self.b.close(fd)
 def verify(self,peer,expected,pidfd):
  self.b.check();pid,uid,gid=peer;c.require((pid,uid,gid)==(expected['pid'],expected['uid'],expected['gid']),'caller_credentials')
  poll=select.poll();poll.register(pidfd,select.POLLIN);c.require(not poll.poll(0),'caller_exited')
  # The held pidfd must refer to this exact PID, not an arbitrary live process.
  info=self.proc(os.getpid(),'fdinfo/'+str(pidfd));match=re.search(rb'^Pid:\s*(\d+)$',info,re.M);c.require(match and int(match[1])==pid,'pidfd_identity')
  start=self.proc(pid,'stat').rpartition(b') ')[2].split();c.require(len(start)>19 and int(start[19])==expected['start_ticks'],'caller_start')
  status=self.proc(pid,'status')
  for label,value in ((b'Uid',uid),(b'Gid',gid)):
   match=re.search(rb'^'+label+rb':\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$',status,re.M);c.require(match and all(int(x)==value for x in match.groups()),'caller_identity_transition')
  cg=self.proc(pid,'cgroup').decode();c.require(cg=='0::'+expected['cgroup']+'\n','caller_cgroup')
  owner=self.owner();path=self.scalar(self.call(owner,'/org/freedesktop/systemd1','org.freedesktop.systemd1.Manager','GetUnitByPID','u',str(pid)),'o');c.require(re.fullmatch('/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+',path) is not None,'manager_unit_path')
  ui='org.freedesktop.systemd1.Unit';si='org.freedesktop.systemd1.Service'
  c.require(self.prop(owner,path,ui,'Id','s')==expected['unit'] and self.prop(owner,path,ui,'ControlGroup','s')==expected['cgroup'],'manager_unit_binding')
  invocation=self.prop(owner,path,ui,'InvocationID','ay');c.require(type(invocation) is list and bytes(invocation).hex()==expected['invocation_id'],'manager_invocation')
  c.require(self.prop(owner,path,si,'MainPID','u')==pid and self.prop(owner,path,si,'User','s')=='saaoe' and self.prop(owner,path,si,'Group','s')=='saaoe','manager_service_identity')
  c.require(self.prop(owner,path,ui,'ActiveState','s') in {'activating','active'},'manager_inactive')
  job=self.prop(owner,path,ui,'Job','(uo)');c.require(job==[expected['job_id'],expected['job_path']],'manager_job')
  c.require(self.owner()==owner and not poll.poll(0),'manager_or_process_changed');return True
