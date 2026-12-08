"""Pinned disposable root-fixture retest; no install or systemd execution."""
import os,stat,sys,re,json,pathlib,tempfile,subprocess,hashlib,datetime
P=pathlib.Path('/home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/candidate-journal-age-r3')
PIN='8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58'
D=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
F=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
ENV={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent','PYTHONDONTWRITEBYTECODE':'1'}
PROTECTED={
'/usr/bin/python3.12':'6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410',
'/usr/bin/systemctl':'37ec607113f55f1b385b4fa75588a43402aec0de57927500763b267713f10f63',
'/usr/local/lib/saaoe/saaoe_recovery.py':'78af78eaadbbe22fbb57d106c69492af66b3026b588c7913e30ba3306b001ae7',
'/usr/local/lib/saaoe/saaoe_offhost.py':'bfb291db766af78ac84295cf5cb09f795d13468658c2eef230da52db26fb961a',
'/usr/local/lib/saaoe/manual-qualification/fresh-spec-v3-20261114/candidate/sysethic_transport.py':'7663b873500178a995385812151d05b41b330c86912c956dd43946480ad98697',
'/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-capture-bootstrap-r2-20261203/SHA256SUMS':'8d1c875d47e106e03cef2d8a881601b6ed0cb1a030df2f9bd79b7d63b0e2b0ed',
'/var/lib/saaoe-helper-rollbacks/coordinated-authorizations-v3/133fedbee82d3ddfa7d4e7bd50339ebe.json':'6cfc5528892ce5f62ff29ae6276615b46a29c1c7b1168e8ea50f14d42b0a3c4f'}
sha=lambda b:hashlib.sha256(b).hexdigest()
def need(ok,code):
 if not ok:raise RuntimeError(code)
def read(path,limit):
 path=pathlib.Path(path);parent=os.open('/',D)
 try:
  for name in path.parts[1:-1]:
   child=os.open(name,D,dir_fd=parent);os.close(parent);parent=child
  fd=os.open(path.name,F,dir_fd=parent)
  try:
   before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=limit,'file_type_or_size');raw=b''
   while True:
    part=os.read(fd,65536)
    if not part:break
    raw+=part;need(len(raw)<=limit,'read_limit')
   signature=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_uid,s.st_gid,s.st_mtime_ns,s.st_ctime_ns)
   need(signature(before)==signature(os.fstat(fd))==signature(os.stat(path.name,dir_fd=parent,follow_symlinks=False)),'file_mutation');return raw
  finally:os.close(fd)
 finally:os.close(parent)
def authenticate():
 manifest=read(P/'SHA256SUMS',1024*1024);need(sha(manifest)==PIN,'candidate_manifest');files={};total=0
 for line in manifest.decode().splitlines():
  pin,name=line.split('  ',1);need(re.fullmatch('[0-9a-f]{64}',pin) and name not in files and not name.startswith('/') and all(x not in ('','.','..') for x in name.split('/')),'manifest_path');raw=read(P/name,8*1024*1024);need(sha(raw)==pin,'component_hash');files[name]=raw;total+=len(raw);need(len(files)<=2048 and total<=64*1024*1024,'package_budget')
 actual=set()
 for root,dirs,names in os.walk(P,followlinks=False):
  for name in dirs:need(not pathlib.Path(root,name).is_symlink(),'directory_symlink')
  for name in names:actual.add(str(pathlib.Path(root,name).relative_to(P)))
 need(actual==set(files)|{'SHA256SUMS'},'candidate_namespace');return files

def state():
 r=subprocess.run(['/usr/bin/systemctl','show','saaoe.service','saaoe-backup.timer','-p','Id','-p','MainPID','-p','NRestarts','-p','ActiveState','-p','InvocationID','-p','UnitFileState'],capture_output=True,env=ENV,timeout=10);need(r.returncode==0,'service_observation');return r.stdout.decode()
rows=[];before=None;result={};evidence=None
try:
 need(os.geteuid()==os.getegid()==0 and sys.flags.isolated and sys.flags.no_site,'root_isolation_required');files=authenticate();need({p:sha(read(p,16*1024*1024)) for p in PROTECTED}==PROTECTED,'protected_pins');before=state()
 # Sticky root-owned /var/tmp prevents an unprivileged writable ancestor
 # from renaming/replacing the root evidence directory during publication.
 parent=pathlib.Path('/var/tmp');info=parent.lstat();need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o1777,'evidence_parent_trust');evidence=pathlib.Path(tempfile.mkdtemp(prefix='sysethic-root-retest-evidence-',dir=parent));evidence.chmod(0o700)
 with tempfile.TemporaryDirectory(prefix='sysethic-recovered-root-fixtures-') as directory:
  copy=pathlib.Path(directory);copy.chmod(0o700)
  for name,raw in files.items():
   f=copy/name;f.parent.mkdir(parents=True,exist_ok=True);fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
   with os.fdopen(fd,'wb') as stream:stream.write(raw)
  for root,dirs,names in os.walk(copy):os.chmod(root,0o700)
  for name,expected,extra in [('test_completion_journal.py',31,[]),('root_completion.py',2,[]),('root_attempt_guard.py',6,[]),('root_boundaries.py',4,[]),('root_session.py',1,[]),('privileged_adoption_probe.py',15,['--run-isolated-privilege-tests'])]:
   command=['/usr/bin/python3.12','-I','-S','-B',str(copy/'tests'/name),*extra]
   if name=='root_completion.py':command=['/usr/bin/python3.12','-I','-S','-B',str(copy/'operational/root-completion-diagnostic.py'),str(copy)]
   r=subprocess.run(command,cwd='/tmp',env=ENV,capture_output=True,timeout=180);raw=r.stdout+r.stderr;(evidence/(name+'.log')).write_bytes(raw);counts=re.findall(rb'Ran (\d+) tests?',raw);skips=re.search(rb'skipped=(\d+)',raw);row={'suite':name,'tests':int(counts[-1]) if counts else 0,'expected':expected,'returncode':r.returncode,'skips':int(skips[1]) if skips else 0,'log_sha256':sha(raw)};rows.append(row);(evidence/'progress.json').write_text(json.dumps(rows,indent=2)+'\n');need(r.returncode==0 and row['tests']==expected and not row['skips'],'privileged_fixture_failure:'+name)
 result={'status':'ROOT_FIXTURES_PASS_PRODUCTION_HOLD','passes':sum(x['tests'] for x in rows),'independent_acceptance':False,'systemd_delivery_tested':False,'staging_performed':False}
except BaseException as error:result={'status':'HOLD_ROOT_AUDIT_FAILURE','error_type':type(error).__name__,'reason':str(error) if isinstance(error,RuntimeError) else 'root_fixture_or_copy_incomplete'}
if before is not None:
 try:
  checks={'candidate_authentication':bool(authenticate()),'protected_artifacts_unchanged':{p:sha(read(p,16*1024*1024)) for p in PROTECTED}==PROTECTED,'production_service_state_unchanged':state()==before};result['preservation']=checks
  if not all(checks.values()):result['status']='HOLD_PRESERVATION_CHECK_FAILED'
 except BaseException as error:result['status']='HOLD_PRESERVATION_CHECK_FAILED';result['preservation_error']=type(error).__name__
result.update(candidate=str(P),candidate_manifest=PIN,tests=rows,production_operations=0,services_started=0,b2_requests=0,completed_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
if evidence is not None:
 if result['status']!='ROOT_FIXTURES_PASS_PRODUCTION_HOLD' and (evidence/'root_completion.py.log').exists():result['synthetic_completion_log']=(evidence/'root_completion.py.log').read_text(errors='replace')[-32768:]
 (evidence/'result.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 for f in evidence.iterdir():f.chmod(0o600)
 manifest=''.join(sha(f.read_bytes())+'  '+f.name+'\n' for f in sorted(evidence.iterdir()));(evidence/'SHA256SUMS').write_text(manifest);(evidence/'SHA256SUMS').chmod(0o600);result.update(evidence=str(evidence),evidence_manifest=sha(manifest.encode()))
print(json.dumps(result,sort_keys=True))
raise SystemExit(0 if result['status']=='ROOT_FIXTURES_PASS_PRODUCTION_HOLD' else 1)
