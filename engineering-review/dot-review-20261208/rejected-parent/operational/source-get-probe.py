"""One bounded notification-only source observation; no database-content read."""
import os,stat,pathlib,json,hashlib,datetime,time,tempfile,subprocess,select,ctypes
P=pathlib.Path
PID=697690;INVOCATION='bbd33f7ee703430dab66223c560ed1eb';DB=(64770,572213,996,987,0o600)
ENV={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','PYTHONDONTWRITEBYTECODE':'1'}
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def fixed_read(path,pin,limit):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size<=limit,'input_bound');raw=os.read(fd,limit+1);z=os.fstat(fd);identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns);need(identity(a)==identity(z)==identity(os.lstat(path)) and len(raw)==a.st_size and sha(raw)==pin,'input_identity');return raw
 finally:os.close(fd)
def properties(unit,names):
 q=subprocess.run(['/usr/bin/systemctl','show',unit,*['--property='+n for n in names]],stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=8,env=ENV,cwd='/');need(q.returncode==0,'unit_query');return dict(l.split('=',1) for l in q.stdout.splitlines() if '=' in l)
def service():return properties('saaoe.service',['MainPID','InvocationID','NRestarts','ActiveState'])
def timer():return properties('saaoe-backup.timer',['ActiveState','UnitFileState'])
def file_identity(s):return(s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))

SNIPPET_SHA='98f75ffdb34176016d7cf62398d31a90919a2c744fbeda615a590094b6a2829f'

def bounded_kernel_read(path,limit=65536):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  raw=os.read(fd,limit+1);need(len(raw)<=limit,'kernel_metadata_bound');return raw
 finally:os.close(fd)
def certify_get_source():
 import ast
 source=fixed_read('/opt/saaoe/web/saaoe_api.py','a36174e7ed641a11490fbed92346a7acda891d9c71a38e3771a11b73de24924c',1024**2).decode();tree=ast.parse(source);functions={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
 expected="""def active_admin_exists():
    rows = _db_query("SELECT COUNT(*) AS count FROM users WHERE role = ? AND active = 1", ('admin',))
    return int(rows[0]['count']) > 0 if rows else False
"""
 need(ast.dump(functions['active_admin_exists'],include_attributes=False)==ast.dump(ast.parse(expected).body[0],include_attributes=False),'read_only_predicate_changed')
 public=[]
 for node in tree.body:
  if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='PUBLIC_ENDPOINTS' for t in node.targets):public.append(ast.literal_eval(node.value))
 need(len(public)==1 and 'setup' in public[0],'setup_not_public')
 # Authenticate the complete source of the route and global request hooks against
 # the already collected approved source record, without executing them.
 evidence=fixed_read('/tmp/sysethic-source-path-diagnostic-bag7n_h9/approved-route-snippets.json',SNIPPET_SHA,65536)
 snippets=json.loads(evidence)
 for name in ['setup','require_authentication','audit_unlogged_protected_mutation','_db_query']:
  row=next(x for x in snippets if x['name']==name);expected_node=ast.parse(row['source']).body[0];need(ast.dump(functions[name],include_attributes=False)==ast.dump(expected_node,include_attributes=False),'approved_route_or_hook_changed')
 return {'source_sha256':'a36174e7ed641a11490fbed92346a7acda891d9c71a38e3771a11b73de24924c','route':'GET /setup','sql_kind':'SELECT COUNT only','post_not_requested':True}
def certify_listener():
 listeners=set()
 for line in bounded_kernel_read('/proc/'+str(PID)+'/net/tcp').decode().splitlines()[1:]:
  fields=line.split()
  if len(fields)>9 and fields[1]=='0100007F:1389' and fields[3]=='0A':listeners.add(int(fields[9]))
 need(len(listeners)==1,'local_listener_missing_or_ambiguous');names=os.listdir('/proc/'+str(PID)+'/fd');need(len(names)<=4096,'source_fd_budget');owned=set()
 for n in names:
  need(n.isdigit(),'source_fd_name')
  try:
   s=os.stat('/proc/'+str(PID)+'/fd/'+n)
   if stat.S_ISSOCK(s.st_mode) and s.st_ino in listeners:owned.add(s.st_ino)
  except FileNotFoundError:continue
 need(owned==listeners,'source_does_not_own_listener');return {'host':'127.0.0.1','port':5001,'owner_pid':PID,'socket_inode':next(iter(owned))}
def one_local_get():
 import socket
 # No proxy, cookies, credentials, redirects, request body or stored response body.
 with socket.create_connection(('127.0.0.1',5001),timeout=5) as connection:
  connection.settimeout(5);connection.sendall(b'GET /setup HTTP/1.1\r\nHost: 127.0.0.1:5001\r\nConnection: close\r\n\r\n');header=bytearray();end=time.monotonic()+5
  while not header.endswith(b'\r\n\r\n'):
   need(time.monotonic()<end and len(header)<8192,'http_header_bound');b=connection.recv(1);need(bool(b),'http_header_truncated');header.extend(b)
  first=bytes(header).split(b'\r\n',1)[0];need(first.startswith((b'HTTP/1.1 ',b'HTTP/1.0 ')),'http_status_format');parts=first.split(b' ');need(len(parts)>=2 and parts[1].isdigit(),'http_status');code=int(parts[1]);need(code==302,'setup_get_did_not_redirect_stop_no_retry');return {'method':'GET','path':'/setup','status':code,'redirect_followed':False,'response_body_read':False,'credentials_sent':False}

need(os.geteuid()==os.getegid()==0,'root_only_never_saaoe');os.umask(0o077)
out=P(tempfile.mkdtemp(prefix='sysethic-source-get-evidence-'));report={'status':'HOLD','production_execution':'HOLD','database_contents_read':False,'configuration_read':False,'events_requested':['FAN_OPEN'],'permission_events_requested':False,'application_requests_generated':0,'services_started':0,'production_operations':0,'production_attestation_created':False,'production_authorization_created':False,'b2_requests':0,'atomic_consistency':False};budget=None;lineage=[];pidfd=dbfd=sensor=-1;reserved=0
try:
 before=service();report['service_before']=before;report['timer_before']=timer();need(before=={'MainPID':str(PID),'InvocationID':INVOCATION,'NRestarts':'0','ActiveState':'active'},'service_changed');need(report['timer_before']=={'ActiveState':'inactive','UnitFileState':'disabled'},'timer_changed')
 accepted=fixed_read('/tmp/sysethic-source-checker-review-r2-np4ye5ml/source_checker_candidate.py','5dcd0c07f07088ffdf15dde3c832fbc716195df35e01559a9bbfe4ed1b8c21e0',65536);checker={'__name__':'accepted_checker_definitions'};exec(compile(accepted,'<accepted-checker>','exec'),checker)
 need(sha(checker['read_trusted'](P('/usr/bin/python3.12'),32*1024**2))==checker['PYTHON_SHA'],'interpreter_changed');checker['authenticate_stage']();sys=checker['sys'];sys.path[:0]=[str(checker['STAGE']/'new'),str(checker['STAGE']/'upstream/components')]
 import source_binding as source
 c=source.c;budget=c.Budget(c.Limits(metadata=16*1024**2,fds=32,seconds=45));source.APPROVED_LOCATION.inspect(budget);first=source.source_state(budget);need(first['pid']==PID and first['invocation']==INVOCATION,'authenticated_source_mismatch');report['authenticated_service_before']=first
 proof=fixed_read('/tmp/sysethic-event-fixture-evidence-7dz_e2_5/source.py','26a18c6ee09dcca91331f8582ab17ea1f2e6bd20eb4ca18e48ce3f6d3dbef9b2',65536);module={'__name__':'tested_event_decoder'};exec(compile(proof,'<tested-event-decoder>','exec'),module);decode=module['decode'];META=module['META']
 lineage=c.open_root('/opt/saaoe/data',budget);parent=lineage[-1][2];dbfd=budget.open('saaoe.db',os.O_PATH|os.O_NOFOLLOW,dir_fd=parent);s=os.fstat(dbfd);budget.st();need(stat.S_ISREG(s.st_mode) and file_identity(s)==DB,'database_identity');budget.charge('fds',1);pidfd=os.pidfd_open(PID);alive=select.poll();alive.register(pidfd,select.POLLIN)
 libc=ctypes.CDLL(None,use_errno=True);init=libc.fanotify_init;init.argtypes=[ctypes.c_uint,ctypes.c_uint];init.restype=ctypes.c_int;mark=libc.fanotify_mark;mark.argtypes=[ctypes.c_int,ctypes.c_uint,ctypes.c_ulonglong,ctypes.c_int,ctypes.c_char_p];mark.restype=ctypes.c_int
 budget.charge('fds',1);sensor=init(0x1|0x2|0x0,os.O_RDONLY|os.O_CLOEXEC|getattr(os,'O_LARGEFILE',0))
 if sensor<0:budget._counts['fds']-=1;raise OSError(ctypes.get_errno(),'notification_init_unavailable')
 if mark(sensor,0x1|0x4,0x20,parent,b'saaoe.db')<0:raise OSError(ctypes.get_errno(),'notification_mark_unavailable')
 c.check_lineage(lineage,budget);need(file_identity(os.stat('saaoe.db',dir_fd=parent,follow_symlinks=False))==DB,'marked_path_changed')
 deadline=time.monotonic()+30;poll=select.poll();poll.register(sensor,select.POLLIN);count=0;matched=None;report['observation_started_at_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
 report['read_only_request_source_review']=certify_get_source();report['listener']=certify_listener();need(not alive.poll(0),'source_process_exited_before_get');report['application_requests_generated']=1;report['http_probe']=one_local_get()
 while time.monotonic()<deadline:
  budget.check();need(not alive.poll(0),'source_process_exited')
  if not poll.poll(min(100,max(1,int((deadline-time.monotonic())*1000)))):continue
  # Reserve before read: the kernel can deliver at most 16 descriptors in 384 bytes.
  budget.charge('fds',16);reserved=16;fds=[]
  try:
   raw=os.read(sensor,24*16);budget.charge('metadata',len(raw));fds=[META.unpack_from(raw,i)[5] for i in range(0,len(raw)-23,24) if META.unpack_from(raw,i)[5]>=0];events=decode(raw);count+=len(events);need(count<=128,'event_count_budget')
   for eventfd,eventpid in events:
    z=os.fstat(eventfd);budget.st();need(stat.S_ISREG(z.st_mode) and file_identity(z)==DB,'event_file_identity')
    if eventpid==PID:
     need(not alive.poll(0),'source_process_exited');matched={'event_pid':eventpid,'device':z.st_dev,'inode':z.st_ino,'uid':z.st_uid,'gid':z.st_gid,'mode':oct(stat.S_IMODE(z.st_mode)),'event_descriptor_held_during_fstat':True,'event_type':'FAN_OPEN','observed_at_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'contents_read':False}
  finally:
   for eventfd in fds:os.close(eventfd)
   budget._counts['fds']-=reserved;reserved=0
  if matched:break
 second=source.source_state(budget);c.check_lineage(lineage,budget);need(first==second and not alive.poll(0) and file_identity(os.fstat(dbfd))==DB and file_identity(os.stat('saaoe.db',dir_fd=parent,follow_symlinks=False))==DB,'source_changed_during_observation');report['authenticated_service_after']=second;report['events_processed']=count;report['kernel_open_witness']=matched;report['status']='KERNEL_SERVICE_OPEN_INODE_BINDING_PASS' if matched else 'UNVERIFIED_NO_SERVICE_OPEN_EVENT';report['used']=dict(budget.used);report['maximum_observation_seconds']=30;report['backup_started_at_utc']=None
except Exception as error:report.update(status='HOLD_EVENT_OBSERVATION_FAILED',error_type=type(error).__name__,reason=str(error))
finally:
 if budget is not None:
  for fd in (sensor,pidfd,dbfd):
   if fd>=0:budget.close(fd)
  for _,_,fd,_ in reversed(lineage):budget.close(fd)
 try:
  report['service_after']=service();report['timer_after']=timer();need(report.get('service_before')==report['service_after'] and report.get('timer_before')==report['timer_after'],'service_or_timer_changed');report['production_service_unchanged']=True
 except Exception as e:report.update(status='HOLD_PRESERVATION_UNCERTAIN',preservation_error=type(e).__name__)
 report['completed_at_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat();(out/'result.json').write_text(json.dumps(report,indent=2)+'\n');(out/'observer.py').write_bytes(P(__file__).read_bytes());(out/'SHA256SUMS').write_text(''.join(sha(p.read_bytes())+'  '+p.name+'\n' for p in sorted(out.iterdir()) if p.name!='SHA256SUMS'))
 for p in out.iterdir():p.chmod(0o600);os.chown(p,1000,1000)
 os.chown(out,1000,1000);print(json.dumps({'status':report['status'],'evidence':str(out),'manifest_sha256':sha((out/'SHA256SUMS').read_bytes()),'kernel_open_witness':report.get('kernel_open_witness'),'reason':report.get('reason'),'production_operations':0,'b2_requests':0}))
