"""Explicit future dispatcher. No CLI and no automatic invocation or transport.

Production entry requires root-owned, hash-approved one-operation authorization.
Only fixed capture/verify units can be launched. Root owns journal collection.
"""
import contextlib,ctypes,selectors,datetime as dt,hashlib,importlib.util,json,os,pwd,select,signal,socket,stat,subprocess,sys,time,threading
from pathlib import Path
import workflow_common as w
import qualification_producer as producer
import specification_generator as generator
import privileged_adoption as adoption
import secure_directories as directories
import inventory_reader as inventory
import safe_git

PYTHON='/usr/bin/python3.12'
PYTHON_SHA256='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
RECOVERY='/usr/local/lib/saaoe/saaoe_recovery.py'
OFFHOST='/usr/local/lib/saaoe/saaoe_offhost.py'
OFFHOST_ROOT=Path('/var/lib/saaoe-offhost')
INVENTORY_READER_SHA256='3844ac0dc865dbcd43535ecfdf2ac276bd6dfec9af32b842212730e58cd2c0a2'
SAFE_GIT_SHA256='b209154de962cbddc009d46935bc76c5aad2aab7ac819f6b1c0edc1526370c0c'
CAPTURE_ADAPTER_SHA256='01512bc9251cd7d6d0b08e1c19e4650525721ba613984600e31a561a810c4d48'
AUTH_FIELDS={'format','operation_id','scope','authorized_at_utc','expires_at_utc','uploader_key_name','uploader_key_id_sha256','uploader_expiration_utc','service_invocation_id','source_binding_verified_at_utc'}
MAX_FRAME=1024*1024
RPC_LIMIT=32
SESSION_SECONDS=600

def clean_controller_environment():
    allowed={'PATH','LANG','HOME','LC_ALL','LC_CTYPE','PYTHONDONTWRITEBYTECODE','PYTHONNOUSERSITE','GIT_CONFIG_NOSYSTEM','GIT_CONFIG_GLOBAL','GIT_OPTIONAL_LOCKS'}
    w.require(set(os.environ)<=allowed and os.environ.get('PATH')=='/usr/bin:/bin' and os.environ.get('HOME')=='/nonexistent','clean_root_environment_required')
    for name in ['GIT_CONFIG_GLOBAL']:
        w.require(name not in os.environ or os.environ[name]=='/dev/null','clean_root_environment_required')
    return True

def authorization(data,*,clock=w.now):
    w.exact(data,AUTH_FIELDS);w.operation(data['operation_id']);w.hash_value(data['uploader_key_id_sha256'])
    w.require(data['format']=='sysethic-coordinated-authorization-v2' and data['scope']=='one-capture-local-qualification-and-specification-only','explicit_scope_required')
    start,end=w.timestamp(data['authorized_at_utc']),w.timestamp(data['expires_at_utc'])
    w.require(isinstance(data['service_invocation_id'],str) and __import__('re').fullmatch('[a-f0-9]{32}',data['service_invocation_id']) is not None,'service_invocation_required')
    verified=w.timestamp(data['source_binding_verified_at_utc']);w.require(start-dt.timedelta(seconds=60)<=verified<=start,'fresh_source_binding_attestation_required')
    w.require(start<=clock()<=end and 0<(end-start).total_seconds()<=300,'authorization_expired_or_unbounded')
    w.require(isinstance(data['uploader_key_name'],str) and __import__('re').fullmatch('sysethic-production-uploader-[A-Za-z0-9_-]+',data['uploader_key_name']) is not None,'uploader_name')
    w.require((w.timestamp(data['uploader_expiration_utc'])-clock()).total_seconds()>=7200,'uploader_margin')
    return data

def _run(args,timeout):
    # Bounded output AND bounded cleanup; never wait indefinitely after kill.
    process=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent','PYTHONNOUSERSITE':'1','PYTHONSAFEPATH':'1','PYTHONDONTWRITEBYTECODE':'1','GIT_OPTIONAL_LOCKS':'0'},cwd='/')
    selector=selectors.DefaultSelector();streams=[process.stdout,process.stderr];chunks=[];total=0;deadline=time.monotonic()+timeout
    try:
        for stream in streams:selector.register(stream,selectors.EVENT_READ)
        while selector.get_map():
            remaining=deadline-time.monotonic();w.require(remaining>0,'fixed_command_timeout')
            ready=selector.select(remaining);w.require(bool(ready),'fixed_command_timeout')
            for key,_ in ready:
                data=os.read(key.fileobj.fileno(),65536)
                if not data:selector.unregister(key.fileobj);continue
                total+=len(data);w.require(total<=MAX_FRAME,'command_output_limit')
                if key.fileobj is process.stdout:chunks.append(data)
        remaining=deadline-time.monotonic();w.require(remaining>0,'fixed_command_timeout')
        result=process.wait(timeout=min(remaining,2));w.require(result==0,'fixed_command_failed_'+Path(args[0]).name+'_'+str(result))
        return b''.join(chunks).decode('utf-8','strict').strip()
    finally:
        errors=[]
        with _block_cleanup_signals():
            try:selector.close()
            except BaseException as error:errors.append(type(error).__name__)
            for stream in streams:
                try:stream.close()
                except BaseException as error:errors.append(type(error).__name__)
            if process.poll() is None:
                try:process.kill()
                except ProcessLookupError:pass
                except BaseException as error:errors.append(type(error).__name__)
                try:process.wait(timeout=2)
                except BaseException as error:errors.append(type(error).__name__)
        w.require(not errors,'fixed_command_cleanup_uncertain')

def _props(unit,keys):return dict(x.split('=',1) for x in _run(['/usr/bin/systemctl','show',unit,*['-p'+k for k in keys]],10).splitlines() if '=' in x)
def _file_hash(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def _helper_pins():
    for name,pin in [(RECOVERY,w.CONTRACT['RECOVERY_SHA']),(OFFHOST,w.CONTRACT['OFFHOST_SHA'])]:
        p=w.no_links(name);s=p.stat();w.require(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o644 and _file_hash(p)==pin,'installed_helper_changed')
    w.require(PYTHON=='/usr/bin/python3.12','qualification_python_path_changed')
    w.no_links(Path(PYTHON));real=Path(PYTHON).resolve(strict=True);w.no_links(real);info=real.stat()
    w.require(real.parent==Path('/usr/bin') and __import__('re').fullmatch(r'python3\.[0-9]+',real.name) is not None and stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and not info.st_mode&0o022,'approved_python_target')
    for parent in [real.parent,*real.parent.parents]:
        w.no_links(parent);parent_info=parent.stat()
        w.require(stat.S_ISDIR(parent_info.st_mode) and parent_info.st_uid==parent_info.st_gid==0 and not parent_info.st_mode&0o022,'qualification_python_parent_untrusted')
        w.require('system.posix_acl_access' not in os.listxattr(parent,follow_symlinks=False),'qualification_python_parent_acl_requires_review')
    w.require(real==Path(PYTHON) and bool(info.st_mode&0o111) and _file_hash(real)==PYTHON_SHA256,'qualification_python_hash_or_path_changed')
    git_identity=safe_git.check_binary()
    application=inventory.production_inventory()
    return {'literal':PYTHON,'resolved':str(real),'sha256':_file_hash(real),'git_binary_sha256':git_identity,'application_packages_sha256':application['packages_sha256'],'application_metadata_sha256':application['metadata_sha256']}

def _trusted_program(capture):
    texts={}
    names=[('inventory_reader.py',INVENTORY_READER_SHA256),('safe_git.py',SAFE_GIT_SHA256)]
    if capture:names.append(('capture_adapter.py',CAPTURE_ADAPTER_SHA256))
    for name,pin in names:
        p=w.no_links(Path(__file__).with_name(name));info=p.lstat()
        w.require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and info.st_size<=65536,'capture_component_metadata')
        data=p.read_bytes();w.require(hashlib.sha256(data).hexdigest()==pin,'capture_component_hash');texts[name]=data.decode('utf-8')
    program='import sys,types\n'
    for name in ['inventory_reader','safe_git']:
        program+='m=types.ModuleType('+repr(name)+')\n'
        program+='exec(compile('+repr(texts[name+'.py'])+','+repr('<trusted-'+name+'>')+',"exec"),m.__dict__)\n'
        program+='sys.modules['+repr(name)+']=m\n'
    if capture:program+='exec(compile('+repr(texts['capture_adapter.py'])+',"<trusted-capture-adapter>","exec"),{"__name__":"__main__"})\n'
    else:program+='sys.modules["safe_git"].main()\n'
    w.require(len(program.encode())<=65536,'capture_program_size');return program

def _capture_program():return _trusted_program(True)
def _git_program():return _trusted_program(False)

def _owned_root(path,uid,gid,mode=0o700):
    directories.ensure(path,uid,gid,mode)

# Fixed reviewed transient policy; oneshot completion is after ExecStart exits.
# RuntimeMaxSec does not constrain oneshot activation: use TimeoutStartSec.
def unit_policy():
    return ['Type=oneshot','User=saaoe','Group=saaoe','UMask=0077',
            'NoNewPrivileges=yes','CapabilityBoundingSet=','AmbientCapabilities=',
            'WorkingDirectory=/','PrivateTmp=yes','PrivateDevices=yes','ProtectSystem=strict',
            'ProtectHome=yes','ProtectKernelTunables=yes','ProtectKernelModules=yes',
            'ProtectControlGroups=yes','RestrictAddressFamilies=AF_UNIX',
            'PrivateNetwork=yes','Restart=no','TimeoutStartSec=180',
            'TimeoutStopSec=10','KillMode=control-group','SendSIGKILL=yes']

def policy_args():return [arg for value in unit_policy() for arg in ['-p',value]]

def pending_workspace_check(snapshot_root,dispatch_root):
    for entry in Path(snapshot_root).iterdir():
        w.no_links(entry)
        if entry.name.startswith('.pending-'):raise w.Stop('unfinished_snapshot_workspace')
        if entry.name.startswith('.qualification-'):
            op=w.operation(entry.name[len('.qualification-'):]);proof=Path(dispatch_root)/op/'complete.json';w.require(not list(proof.parent.glob('*.pending')) and not (proof.parent/'failure.json').exists(),'uncertain_completion_publication')
            w.require(proof.is_file(),'uncertain_snapshot_publication');record=w.read_json(proof)
            if 'completion_journal_sha256' in record:
                from completion_journal import verify_complete
                verify_complete(proof.parent,record)
            w.require(record.get('operation_id')==op and record.get('status')=='QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED' and record.get('transport_execution_authorized') is False,'uncertain_snapshot_publication')
    return True

class ProductionBackend:
    """Root-only OS boundary; no executable or unit comes from the actor."""
    def __init__(self,auth,start_bound):
        self.auth=auth;self.op=auth['operation_id'];self.start=start_bound;self.boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-','')
        self.capture_root=w.SNAPSHOTS/('.qualification-'+self.op)/'capture';self.bundle=None;self.verified_artifacts=None;self.started_units=[];self.capture_window_end=None
    def root(self):w.require(os.geteuid()==os.getegid()==0 and socket.gethostname()=='racknerd-f79a40a','root_on_expected_vps_required')
    def binding(self):
        self.root();interpreter=_helper_pins()
        if not hasattr(self,'interpreter'):self.interpreter=interpreter
        w.require(self.interpreter==interpreter,'interpreter_changed');source=w.no_links(w.PRODUCTION['database_path']);s=source.stat()
        w.require(stat.S_ISREG(s.st_mode) and (s.st_dev,s.st_ino)==(w.PRODUCTION['device'],w.PRODUCTION['inode']) and (s.st_uid,s.st_gid)==(w.WORKER_UID,w.WORKER_GID) and stat.S_IMODE(s.st_mode)==0o600,'source_binding_changed')
        commit=_run(['/usr/bin/sudo','-n','-u','saaoe',PYTHON,'-I','-S','-B','-c',_git_program(),'/opt/saaoe','rev-parse','HEAD'],30)
        dirty=_run(['/usr/bin/sudo','-n','-u','saaoe',PYTHON,'-I','-S','-B','-c',_git_program(),'/opt/saaoe','status','--porcelain','--untracked-files=no'],30)
        w.require(commit==w.PRODUCTION['commit'] and not dirty,'deployment_changed')
        # Active-DB provenance comes from the fresh ROOT-approved preflight
        # attestation. Bind its service invocation unchanged; never read a whole
        # production environment into a process that will later fork an actor.
        state=_props('saaoe.service',['MainPID','InvocationID'])
        w.require(int(state['MainPID'])>0 and state['InvocationID']==self.auth['service_invocation_id'],'attested_service_invocation_changed')
        return dict(w.PRODUCTION)
    def health(self):
        self.binding();service=_props('saaoe.service',['ActiveState','MainPID','NRestarts','InvocationID'])
        w.require(service['ActiveState']=='active' and int(service['MainPID'])>0,'service_not_active')
        w.require(_props('saaoe-backup.timer',['ActiveState','UnitFileState'])=={'ActiveState':'inactive','UnitFileState':'disabled'},'timer_not_disabled')
        w.require(_props('saaoe-backup.service',['ActiveState'])['ActiveState']=='inactive','manual_backup_active')
        w.require(_run(['/usr/bin/curl','--silent','--show-error','--max-time','10','-o','/dev/null','-w','%{http_code}','http://127.0.0.1:5001/healthz'],12)=='200','health_failed')
        return service
    def preflight(self):
        self.before=self.health();pending_workspace_check(w.SNAPSHOTS,w.DISPATCH_ROOT)
        for unit in [w.CAPTURE_UNIT,w.VERIFY_UNIT]:w.require(_props(unit,['LoadState'])['LoadState']=='not-found','fixed_unit_occupied')
        # One conservative budget per physical filesystem, including subsequent
        # verification, encryption and exact-version readback working allowances.
        source=Path(w.PRODUCTION['database_path']);wal=Path(str(source)+'-wal');amount=source.stat().st_size+(wal.stat().st_size if wal.exists() else 0)
        required=16*amount+64*1024**2;seen=set()
        for p in [w.SNAPSHOTS,Path('/tmp'),Path('/var/lib/saaoe-offhost')]:
            dev=p.stat().st_dev
            if dev in seen:continue
            seen.add(dev);v=os.statvfs(p);reserve=max(1024**3,(v.f_blocks*v.f_frsize+9)//10)
            w.require(v.f_bavail*v.f_frsize-required>=reserve and v.f_favail>=1152,'capacity_or_reserve')
        active=[]
        for p in Path('/proc').iterdir():
            if not p.name.isdigit() or int(p.name)==os.getpid():continue
            try:
                args=(p/'cmdline').read_bytes().split(b'\0');exe=args[0].rsplit(b'/',1)[-1]
                if exe in {b'bash',b'sh',b'sudo',b'timeout'}:continue
                if any(any(x in a for x in [b'saaoe_recovery.py',b'saaoe_offhost.py',b'sysethic_transport.py',b'sysethic-fresh-upload.py']) for a in args) or exe in {b'rsync',b'scp',b'pip',b'pip3'} or exe==b'git' and any(x in args for x in [b'pull',b'checkout',b'switch',b'merge',b'rebase',b'reset']):active.append(p.name)
            except (FileNotFoundError,ProcessLookupError):pass
        w.require(not active,'competing_operation')
        for p in w.DISPATCH_ROOT.iterdir():
            if p.name=='.dispatch.lock' or p.name==self.op:continue
            w.require(not p.is_symlink() and p.is_dir(),'unexpected_dispatch_entry')
            w.require((p/'complete.json').is_file(),'unresolved_previous_dispatch')
        return True
    def recipient(self):
        self.root();p=w.no_links(w.RECIPIENT_PATH);s=p.stat()
        w.require(stat.S_ISREG(s.st_mode) and s.st_uid in {0,pwd.getpwnam('atlas').pw_uid} and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,'recipient_permissions')
        value=p.read_text().strip();w.require(value==w.CONTRACT['RECIPIENT'],'recipient_changed');return value
    def helper_pins(self):self.root();_helper_pins();return {'offhost':w.CONTRACT['OFFHOST_SHA'],'recovery':w.CONTRACT['RECOVERY_SHA']}
    def capture(self,path,unit,start):
        self.root();authorization(self.auth);self.binding()
        w.require(path==str(self.capture_root) and unit==w.CAPTURE_UNIT and start==self.start,'capture_request_binding')
        fd=adoption._directory(self.capture_root,w.WORKER_UID,w.WORKER_GID);os.close(fd);w.require(not list(self.capture_root.iterdir()),'capture_root_not_empty')
        self.started_units.append(unit)
        args=['/usr/bin/systemd-run','--quiet','--wait','--collect','--unit='+unit]+policy_args()+['-p','StandardOutput=journal','-p','StandardError=journal','-p','InaccessiblePaths=/opt/saaoe/.env','-p','ReadWritePaths='+str(self.capture_root),PYTHON,'-I','-S','-B','-c',_capture_program(),'--database',w.PRODUCTION['database_path'],'--repo','/opt/saaoe','--output',str(self.capture_root)]
        _run(args,200);self.capture_window_end=w.now().isoformat();self.binding();return True
    def journal(self,unit,start,end):
        self.root();w.require(unit==w.CAPTURE_UNIT and start==self.start and self.capture_window_end is not None and w.timestamp(self.capture_window_end)<=w.timestamp(end)<=w.now(),'journal_request_binding')
        raw=_run(['/usr/bin/journalctl','--system','--no-pager','-o','json','-b',self.boot_id,'-u',unit,'--since','@'+str(w.timestamp(start).timestamp()),'--until','@'+str(w.timestamp(end).timestamp())],15)
        rows=[w.parse(line) for line in raw.splitlines()];w.require(0<len(rows)<=10000,'journal_incomplete')
        fields={'__REALTIME_TIMESTAMP','__MONOTONIC_TIMESTAMP','_BOOT_ID','_PID','_UID','_GID','_SYSTEMD_UNIT','_SYSTEMD_INVOCATION_ID','_COMM','_EXE','_TRANSPORT','INVOCATION_ID','UNIT','MESSAGE_ID','JOB_RESULT','UNIT_RESULT','RESULT'}
        sanitized=[]
        for row in rows:
            item={k:v for k,v in row.items() if k in fields}
            message=row.get('MESSAGE')
            if isinstance(message,str) and message.startswith('{'):
                payload=w.parse(message)
                if isinstance(payload,dict) and 'published' in payload:
                    w.exact(payload,{'published','commit','integrity','application_health'});item['MESSAGE']=json.dumps(payload)
            sanitized.append(item)
        candidates=list(self.capture_root.iterdir());w.require(len(candidates)==1,'multiple_or_missing_capture_bundles')
        bundle=w.no_links(candidates[0]);w.bundle_id(bundle.name);fd=adoption._directory(bundle,w.WORKER_UID,w.WORKER_GID);os.close(fd)
        self.correlated=w.correlate(sanitized,unit,start,end,bundle.name,w.PRODUCTION['commit'],boot_id=self.boot_id);self.bundle=bundle
        return sanitized
    def verify(self,path):
        self.root();p=w.no_links(path);w.require(p.parent==self.capture_root and self.bundle==p and hasattr(self,'correlated'),'verify_path_binding');w.bundle_id(p.name)
        fd=adoption._directory(p,w.WORKER_UID,w.WORKER_GID);os.close(fd);self.bundle=p
        self.started_units.append(w.VERIFY_UNIT)
        args=['/usr/bin/systemd-run','--quiet','--wait','--pipe','--collect','--unit='+w.VERIFY_UNIT]+policy_args()+['-p','InaccessiblePaths=/opt/saaoe/.env /opt/saaoe/data /var/lib/saaoe-offhost',PYTHON,'-I','-S','-B',RECOVERY,'verify',str(p)]
        before_hashes={x.name:adoption.hashlib_file(x) for x in p.iterdir() if x.is_file()}
        manifest_fd=adoption._directory(p,w.WORKER_UID,w.WORKER_GID)
        try:manifest_bytes,_=adoption._read(manifest_fd,'manifest.json',w.WORKER_UID,w.WORKER_GID)
        finally:os.close(manifest_fd)
        manifest=w.parse(manifest_bytes);w.require(manifest.get('versions')==inventory.production_inventory()['versions'],'root_application_inventory_mismatch')
        result=w.parse(_run(args,200));w.require(result.get('bundle')==p.name and result.get('commit')==w.PRODUCTION['commit'] and result.get('integrity')==result.get('schema_preflight')=='ok','local_verify_failed')
        self.verified_artifacts={x.name:adoption.hashlib_file(x) for x in p.iterdir() if x.is_file()};w.require(self.verified_artifacts==before_hashes,'bundle_changed_during_root_verify');self.local_verified_at=w.now().isoformat();return result
    def context(self):
        w.require(hasattr(self,'correlated') and self.verified_artifacts is not None,'root_verification_required')
        w.require(self.health()==self.before and self.recipient()==w.CONTRACT['RECIPIENT'],'production_context_changed');return True
    def cleanup(self):
        # Service cancellation cannot prove an already-started systemd operation
        # did not finish. Persistent operation guards forbid subsequent retries.
        self.root()
        for unit in self.started_units:
            w.require(unit in {w.CAPTURE_UNIT,w.VERIFY_UNIT},'cleanup_unit_binding')
            try:_run(['/usr/bin/systemctl','stop','--no-block',unit],10)
            except BaseException:pass

class Protocol:
    def __init__(self,backend,*,captured=False):self.backend=backend;self.captured=captured;self.phase='PREFLIGHT';self.count=0;self.steps=[]
    def handle(self,request):
        w.exact(request,{'method','args'});self.count+=1;w.require(self.count<=RPC_LIMIT and isinstance(request['args'],list),'rpc_limit_or_shape');method=request['method'];args=request['args']
        arity={'PREFLIGHT':0,'BINDING':0,'RECIPIENT':0,'HELPERS':0,'CAPTURE':3,'JOURNAL':3,'VERIFY':1,'ATTEMPT':1}
        w.require(method in arity and len(args)==arity[method],'rpc_method_or_arity')
        if method=='PREFLIGHT':w.require(self.phase=='PREFLIGHT','duplicate_preflight');self.phase='VERIFIED' if self.captured else 'READY';self.steps.append(method);return True
        if method=='CAPTURE':w.require(self.phase=='READY','capture_out_of_order_or_duplicate');self.phase='CAPTURE_PENDING';result=self.backend.capture(*args);self.phase='CAPTURED'
        elif method=='JOURNAL':w.require(self.phase=='CAPTURED','journal_out_of_order');self.phase='JOURNAL_PENDING';result=self.backend.journal(*args);self.phase='JOURNALED'
        elif method=='VERIFY':w.require(self.phase=='JOURNALED','verify_out_of_order');self.phase='VERIFY_PENDING';result=self.backend.verify(*args);self.phase='VERIFIED'
        elif method=='ATTEMPT':
            w.require(self.captured and self.phase=='VERIFIED','attempt_rpc_not_authorized');result=self.backend.attempt(args[0])
        elif method=='BINDING':result=self.backend.binding()
        elif method=='RECIPIENT':result=self.backend.recipient()
        else:result=self.backend.helper_pins()
        self.steps.append(method);return result

class Proxy:
    helper_sha256=w.CONTRACT['RECOVERY_SHA']
    def __init__(self,call,boot_id):self.call=call;self.journal_boot_id=boot_id
    def capture(self,path,unit,start):return self.call('CAPTURE',[str(path),unit,start])
    def journal(self,unit,start,end):return self.call('JOURNAL',[unit,start,end])
    def verify(self,path):return self.call('VERIFY',[str(path)])

def actor_work(auth,start_bound,call,boot_id,offhost):
    proxy=Proxy(call,boot_id);op=auth['operation_id']
    def preflight():
        with offhost.upload_lock(OFFHOST_ROOT):generator.scan_journals(OFFHOST_ROOT,offhost)
        return call('PREFLIGHT',[])
    pub=producer.produce({'operation_id':op},proxy,binding_check=lambda:call('BINDING',[]),preflight=preflight,start_bound=start_bound)
    request={'operation_id':op,'bundle_path':pub['bundle_path'],'producer_receipt_path':pub['receipt_path'],'producer_receipt_sha256':pub['receipt_sha256'],'uploader_key_name':auth['uploader_key_name'],'uploader_key_id_sha256':auth['uploader_key_id_sha256'],'uploader_expiration_utc':auth['uploader_expiration_utc']}
    generated=generator.generate(request,specification_directory=w.DRAFT_ROOT/op,output=OFFHOST_ROOT,offhost=offhost,binding_check=lambda:call('BINDING',[]),helper_check=lambda:call('HELPERS',[]),recipient_check=lambda:call('RECIPIENT',[]))
    return {'publication':pub,'generated':{'specification_path':generated['specification_path'],'specification_sha256':generated['specification_sha256']}}

def _arm_parent(parent,pidfd):
    w.require(os.getppid()==parent,'controller_lost');poll=select.poll();poll.register(pidfd,select.POLLIN|select.POLLHUP|select.POLLERR);w.require(not poll.poll(0),'controller_lost')
    libc=ctypes.CDLL(None,use_errno=True);libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong];libc.prctl.restype=ctypes.c_int
    w.require(libc.prctl(1,int(signal.SIGKILL),0,0,0)==0,'parent_death_setup');observed=ctypes.c_int(0)
    w.require(libc.prctl(2,ctypes.addressof(observed),0,0,0)==0 and observed.value==signal.SIGKILL,'parent_death_verification')
    w.require(os.getppid()==parent and not poll.poll(0),'controller_lost')
def _no_new_privileges():
    libc=ctypes.CDLL(None,use_errno=True);libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong];libc.prctl.restype=ctypes.c_int
    w.require(libc.prctl(38,1,0,0,0)==0 and libc.prctl(39,0,0,0,0)==1,'actor_no_new_privileges_failed')

def _send(sock,value):
    data=(json.dumps(value,separators=(',',':'))+'\n').encode();w.require(len(data)<=MAX_FRAME,'rpc_frame_limit');sock.sendall(data)
def _recv(sock,*,budget=None,deadline=None):
    data=b''
    while not data.endswith(b'\n'):
        if budget is not None:budget.check()
        if deadline is not None:
            remaining=deadline-time.monotonic();w.require(remaining>0,'rpc_absolute_deadline');sock.settimeout(remaining)
        part=sock.recv(min(65536,MAX_FRAME+1-len(data)));w.require(bool(part),'controller_or_worker_eof');
        if budget is not None:budget.charge('metadata',len(part))
        data+=part;w.require(len(data)<=MAX_FRAME,'rpc_frame_limit')
    return w.parse(data)
@contextlib.contextmanager
def _block_cleanup_signals():
    old=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGINT,signal.SIGTERM,signal.SIGHUP})
    try:yield
    finally:signal.pthread_sigmask(signal.SIG_SETMASK,old)

def _reap(pid):
    deadline=time.monotonic()+2
    while time.monotonic()<deadline:
        try:waited,status=os.waitpid(pid,os.WNOHANG)
        except InterruptedError:continue
        if waited==pid:return status
        time.sleep(.01)
    raise w.Stop('bounded_reap_timeout')

def _root_actor_session(auth,start_bound,backend,offhost,*,actor_function=None,captured=False,handoff_fd=None,budget=None):
    """Root-only fork/RPC boundary. Closing socket revokes future requests first."""
    w.require(os.geteuid()==os.getegid()==0,'root_required');w.require(threading.current_thread() is threading.main_thread() and threading.active_count()==1,'single_threaded_controller_required');
    if budget is not None:
        from operation_budget import OperationBudget
        w.require(type(budget) is OperationBudget and budget.operation_id==auth['operation_id'],'actor_budget_binding');budget.check()
    w.require(not captured or (callable(actor_function) and handoff_fd is not None and budget is not None),'captured_actor_context')
    parent=os.getpid();pidfd=os.pidfd_open(parent,0)
    controller,worker=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM);controller.settimeout(SESSION_SECONDS);worker.settimeout(SESSION_SECONDS)
    pid=None;status=None;protocol=Protocol(backend,captured=captured);result=None
    old={s:signal.getsignal(s) for s in [signal.SIGINT,signal.SIGTERM,signal.SIGHUP]}
    def interrupted(*args):raise w.Stop('controller_interrupted')
    try:
        for sig in old:signal.signal(sig,interrupted)
        mask=signal.pthread_sigmask(signal.SIG_BLOCK,set(old))
        try:pid=os.fork()
        except BaseException:signal.pthread_sigmask(signal.SIG_SETMASK,mask);raise
        if pid==0:
            try:
                controller.close()
                keep={worker.fileno(),pidfd}
                if handoff_fd is not None:keep.add(handoff_fd)
                for name in os.listdir('/proc/self/fd'):
                    fd=int(name)
                    if fd>2 and fd not in keep:
                        try:os.close(fd)
                        except OSError:pass
                null=os.open(os.devnull,os.O_RDWR)
                for stream in [0,1,2]:os.dup2(null,stream)
                if null>2:os.close(null)
                for sig in old:signal.signal(sig,signal.SIG_DFL)
                signal.pthread_sigmask(signal.SIG_SETMASK,mask);_arm_parent(parent,pidfd)
                os.setgroups([]);os.setgid(w.WORKER_GID);_arm_parent(parent,pidfd);os.setuid(w.WORKER_UID);_arm_parent(parent,pidfd);_no_new_privileges()
                import resource
                resource.setrlimit(resource.RLIMIT_NOFILE,((32,32) if captured else (64,64)));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
                libc=ctypes.CDLL(None,use_errno=True);w.require(libc.prctl(4,0,0,0,0)==0,'actor_dumpability_failed')
                os.chdir('/');os.environ.clear();os.environ.update(PATH='/usr/bin:/bin',LANG='C.UTF-8');os.umask(0o077)
                def call(method,args):
                    _arm_parent(parent,pidfd);_send(worker,{'kind':'request','body':{'method':method,'args':args}});reply=_recv(worker);w.require(reply.get('ok') is True,'root_request_denied');_arm_parent(parent,pidfd);return reply['result']
                answer=(actor_work if actor_function is None else actor_function)(auth,start_bound,call,backend.boot_id,offhost);_send(worker,{'kind':'complete','body':answer});os._exit(0)
            except BaseException:
                try:_send(worker,{'kind':'failure','body':{'status':'HOLD'}})
                finally:os._exit(1)
        signal.pthread_sigmask(signal.SIG_SETMASK,mask);worker.close();deadline=min(time.monotonic()+SESSION_SECONDS,budget.deadline_ns/1000000000 if budget is not None else float("inf"))
        while True:
            
            if budget is not None:budget.check()
            remaining=deadline-time.monotonic();w.require(remaining>0,'actor_deadline');controller.settimeout(remaining);frame=_recv(controller,budget=budget,deadline=deadline);w.exact(frame,{'kind','body'})
            if budget is not None:budget.charge('metadata',len(json.dumps(frame).encode()))
            if frame['kind']=='request':_send(controller,{'ok':True,'result':protocol.handle(frame['body'])})
            elif frame['kind']=='complete':w.require(protocol.phase=='VERIFIED','actor_completed_out_of_order');result=frame['body'];break
            else:raise w.Stop('actor_failed_no_retry')
        with _block_cleanup_signals():status=_reap(pid)
        w.require(os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,'actor_exit_failed');return result
    finally:
        # Revocation first; cleanup errors never turn failure into success.
        errors=[]
        try:
            with _block_cleanup_signals():
                for sock in [controller,worker]:
                    try:sock.close()
                    except BaseException as error:errors.append(type(error).__name__)
                try:os.close(pidfd)
                except BaseException as error:errors.append(type(error).__name__)
                if pid and pid>0 and status is None:
                    try:os.kill(pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    except BaseException as error:errors.append(type(error).__name__)
                    try:status=_reap(pid)
                    except BaseException as error:errors.append(type(error).__name__)
        finally:
            for sig,handler in old.items():signal.signal(sig,handler)
        w.require(not errors,'actor_cleanup_failed_HOLD')

def _bind_actor_result(result,backend,start_bound,*,approved_uploader):
    """Root rechecks the actor's claimed publication against root observations."""
    w.exact(result,{'publication','generated'});pub=result['publication'];gen=result['generated'];op=backend.op
    w.exact(pub,{'receipt_path','receipt_sha256','bundle_path','operation_id'});w.exact(gen,{'specification_path','specification_sha256'})
    workspace=w.SNAPSHOTS/('.qualification-'+op);expected_bundle=w.SNAPSHOTS/backend.bundle.name
    w.require(pub['operation_id']==op and str(w.no_links(pub['receipt_path']))==str(workspace/'publication.json') and str(w.no_links(pub['bundle_path']))==str(expected_bundle),'actor_publication_binding')
    w.require(str(w.no_links(gen['specification_path']))==str(w.DRAFT_ROOT/op/'operation.json'),'actor_draft_binding');w.hash_value(gen['specification_sha256'])
    fd=adoption._directory(workspace,w.WORKER_UID,w.WORKER_GID)
    try:data,_=adoption._read(fd,'publication.json',w.WORKER_UID,w.WORKER_GID)
    finally:os.close(fd)
    w.require(w.digest(data)==w.hash_value(pub['receipt_sha256']),'publication_receipt_hash_changed');receipt=w.parse(data);w.exact(receipt,w.RECEIPT_FIELDS)
    w.require(receipt['format']=='sysethic-qualified-publication-v1' and receipt['status']=='SNAPSHOT_QUALIFIED' and receipt['operation_id']==op and receipt['bundle_id']==backend.bundle.name and receipt['bundle_path']==str(expected_bundle) and receipt['source']==w.PRODUCTION and receipt['journal']==backend.correlated,'root_publication_evidence_changed')
    for field,name in [('manifest_sha256','manifest.json'),('database_sha256','database.sqlite3'),('release_sha256','release.tar.gz'),('verification_sha256','verification.json')]:
        w.require(receipt[field]==backend.verified_artifacts[name],'root_verified_binding_changed')
    w.require(receipt['backup_started_at_utc']==start_bound and w.timestamp(backend.local_verified_at)<=w.timestamp(receipt['backup_completed_at_utc'])<=w.timestamp(receipt['final_publication_observed_utc'])<=w.now(),'root_observation_time_binding')
    w.require(receipt['qualification_sha256']==adoption.hashlib_file(expected_bundle/'snapshot-qualification.json'),'qualification_hash_changed')
    draft_fd=adoption._directory(w.DRAFT_ROOT/op,w.WORKER_UID,w.WORKER_GID)
    try:draft,_=adoption._read(draft_fd,'operation.json',w.WORKER_UID,w.WORKER_GID)
    finally:os.close(draft_fd)
    w.require(w.digest(draft)==gen['specification_sha256'],'draft_hash_changed')
    adoption.validate_uploader(w.parse(draft),approved_uploader)
    return result

def dispatch(authorization_path,expected_authorization_sha256):
    """Explicit root entry; stops at root adoption. NEVER starts transport."""
    w.require(os.geteuid()==os.getegid()==0 and socket.gethostname()=='racknerd-f79a40a','authenticated_root_on_expected_vps_required')
    w.require(sys.flags.isolated,'isolated_root_interpreter_required');clean_controller_environment();w.require(threading.current_thread() is threading.main_thread() and threading.active_count()==1,'single_threaded_controller_required')
    p=w.no_links(authorization_path);op=w.operation(p.stem);w.require(str(p)==str(w.AUTH_ROOT/(op+'.json')),'authorization_path_allowlist')
    authfd=adoption._directory(w.AUTH_ROOT,0,0)
    try:data,_=adoption._read(authfd,op+'.json',0,0)
    finally:os.close(authfd)
    w.require(w.digest(data)==w.hash_value(expected_authorization_sha256),'authorization_hash_changed');auth=authorization(w.parse(data));w.require(auth['operation_id']==op,'authorization_operation_changed');_helper_pins()
    _owned_root(w.RUNTIME_ROOT,0,0,0o711)
    for root,uid,gid in [(w.DISPATCH_ROOT,0,0),(w.SPEC_ROOT,0,0),(w.DRAFT_ROOT,w.WORKER_UID,w.WORKER_GID),(w.INBOX_ROOT,w.WORKER_UID,w.WORKER_GID)]:_owned_root(root,uid,gid)
    lockfd=os.open(w.DISPATCH_ROOT/'.dispatch.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    import fcntl
    info=os.fstat(lockfd);w.require(info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o600 and stat.S_ISREG(info.st_mode) and info.st_nlink==1,'unsafe_dispatch_lock')
    try:
        fcntl.flock(lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        # Validate existing operations before creating this operation's guard.
        existing=[p for p in w.DISPATCH_ROOT.iterdir() if p.name!='.dispatch.lock']
        for previous in existing:
            w.require(previous.is_dir() and not previous.is_symlink() and (previous/'complete.json').is_file(),'unresolved_dispatch_blocks_new_capture')
            record=w.read_json(previous/'complete.json');w.require(record.get('operation_id')==previous.name and record.get('status')=='QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED' and record.get('transport_execution_authorized') is False,'invalid_previous_dispatch_completion')
        root=w.DISPATCH_ROOT/op;w.require(not os.path.lexists(root),'operation_already_used');root.mkdir(mode=0o700);w.syncdir(w.DISPATCH_ROOT)
        start=w.now().isoformat();w.publish_json(root/'intent.json',{'operation_id':op,'backup_started_at_utc':start,'authorization_sha256':expected_authorization_sha256,'automatic_retry_authorized':False})
        backend=None
        try:
            backend=ProductionBackend(auth,start)
            # preflight excludes current guard only by the fixed exact operation.
            backend.preflight();backend.recipient()
            sys.dont_write_bytecode=True
            if '/usr/local/lib/saaoe' not in sys.path:sys.path.insert(0,'/usr/local/lib/saaoe')
            recovery_spec=importlib.util.spec_from_file_location('saaoe_recovery',RECOVERY);recovery_module=importlib.util.module_from_spec(recovery_spec);recovery_spec.loader.exec_module(recovery_module);sys.modules['saaoe_recovery']=recovery_module
            module=importlib.util.spec_from_file_location('saaoe_offhost',OFFHOST);offhost=importlib.util.module_from_spec(module);module.loader.exec_module(offhost)
            result=_bind_actor_result(_root_actor_session(auth,start,backend,offhost),backend,start,approved_uploader=adoption.uploader_authority(auth))
            root_spec=adoption.seal_actor_specification(result['generated']['specification_path'],result['generated']['specification_sha256'],op,start_bound=start,expected_artifacts=backend.verified_artifacts,approved_uploader=adoption.uploader_authority(auth),context_check=backend.context)
            handoff=adoption.handoff_to_actor(root_spec['specification_path'],root_spec['specification_sha256'],op,start_bound=start,expected_artifacts=backend.verified_artifacts,approved_uploader=adoption.uploader_authority(auth),context_check=backend.context)
            backend.context();report={'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','operation_id':op,'backup_started_at_utc':start,'publication':result['publication'],'root_specification':root_spec,'actor_handoff':handoff,'transport_execution_authorized':False}
            w.publish_json(root/'complete.json',report);return report
        except BaseException as error:
            cleanup_errors=[]
            if backend is not None:
                try:backend.cleanup()
                except BaseException as cleanup_error:cleanup_errors.append(type(cleanup_error).__name__)
            try:w.publish_json(root/'failure.json',{'status':'HOLD','error_type':type(error).__name__,'cleanup_error_types':cleanup_errors,'automatic_retry_authorized':False})
            except BaseException:pass
            raise
    finally:os.close(lockfd)
