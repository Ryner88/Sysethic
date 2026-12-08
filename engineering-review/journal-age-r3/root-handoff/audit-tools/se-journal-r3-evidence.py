"""Read-only qualification evidence authentication. Never runs candidate code."""
import os,stat,json,hashlib,re,pathlib
E=pathlib.Path('/var/tmp/sysethic-root-retest-evidence-djrkyzob')
EPIN='a2e292d4f17aaa5ea150d00a67c2d59d00aaa8168a06fc9a075252ae3fde3c72'
CPIN='8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58'
STAGE=pathlib.Path('/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r2-20261203')
D=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
F=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
sha=lambda b:hashlib.sha256(b).hexdigest()
def need(ok,code):
 if not ok:raise RuntimeError(code)
def directory(path):
 fd=os.open('/',D)
 try:
  for name in path.parts[1:]:
   child=os.open(name,D,dir_fd=fd);os.close(fd);fd=child;s=os.fstat(fd);need(s.st_uid==s.st_gid==0,'root_directory_owner')
   # The exact /var/tmp parent is root-owned sticky storage; the final evidence
   # directory itself must be root-private and cannot be substituted by atlas.
   if stat.S_IMODE(s.st_mode)&0o022:need(name=='tmp' and stat.S_IMODE(s.st_mode)==0o1777,'root_directory_writable')
  s=os.fstat(fd);need(stat.S_IMODE(s.st_mode)==0o700,'private_root_mode');return fd
 except BaseException:os.close(fd);raise

def read(root,name,limit):
 parts=name.split('/');need(len(parts)<=16 and all(x not in ('','.','..') for x in parts) and not name.startswith('/'),'relative_path');parent=os.dup(root)
 try:
  for part in parts[:-1]:
   child=os.open(part,D,dir_fd=parent);os.close(parent);parent=child;s=os.fstat(parent);need(s.st_uid==s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o700,'private_component_directory')
  fd=os.open(parts[-1],F,dir_fd=parent)
  try:
   before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_uid==before.st_gid==0 and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1 and before.st_size<=limit,'private_component_metadata');raw=b''
   while True:
    part=os.read(fd,65536)
    if not part:break
    raw+=part;need(len(raw)<=limit,'read_bound')
   sig=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_uid,s.st_gid,s.st_mode,s.st_mtime_ns,s.st_ctime_ns);need(sig(before)==sig(os.fstat(fd))==sig(os.stat(parts[-1],dir_fd=parent,follow_symlinks=False)),'component_changed');return raw
  finally:os.close(fd)
 finally:os.close(parent)

def verify():
 need(os.geteuid()==os.getegid()==0,'root_read_only_verification_required');fd=directory(E)
 try:
  m=read(fd,'SHA256SUMS',65536);need(sha(m)==EPIN,'root_evidence_manifest');files={}
  for line in m.decode().splitlines():
   pin,name=line.split('  ',1);need(re.fullmatch('[a-f0-9]{64}',pin) and name not in files and '/' not in name and len(files)<32,'evidence_manifest_entry');raw=read(fd,name,1024*1024);need(sha(raw)==pin,'evidence_component_hash');files[name]=raw
  need(set(os.listdir(fd))==set(files)|{'SHA256SUMS'},'evidence_namespace');result=json.loads(files['result.json']);need(result['status']=='ROOT_FIXTURES_PASS_PRODUCTION_HOLD' and result['candidate_manifest']==CPIN and result['passes']==59 and all(result['preservation'].values()),'root_result_binding');need(result['production_operations']==result['services_started']==result['b2_requests']==0 and result['independent_acceptance'] is False and result['staging_performed'] is False and result['systemd_delivery_tested'] is False,'root_scope_binding');expected={'test_completion_journal.py':31,'root_completion.py':2,'root_attempt_guard.py':6,'root_boundaries.py':4,'root_session.py':1,'privileged_adoption_probe.py':15};rows=[]
  for row in result['tests']:
   name=row['suite'];need(name in expected and row['tests']==expected[name] and row['returncode']==row['skips']==0,'root_suite_result');raw=files[name+'.log'];need(sha(raw)==row['log_sha256'] and re.search(rb'Ran '+str(expected[name]).encode()+rb' tests?',raw) and b'\nOK\n' in raw and b'FAILED (' not in raw,'root_log_result');rows.append({'suite':name,'tests':row['tests'],'log_sha256':row['log_sha256']})
  need(len(rows)==len(expected) and {r['suite'] for r in rows}==set(expected),'root_suite_coverage')
 finally:os.close(fd)
 stage={'status':'NOT_CHECKED_NO_R3_RUNTIME_STAGING_PROVISIONED_BY_THIS_TASK'}
 return {'status':'ROOT_REVIEW_EVIDENCE_AUTHENTICATED','candidate_manifest':CPIN,'evidence':str(E),'evidence_manifest':EPIN,'root_tests':rows,'root_passes':59,'runtime_staging':stage,'independent_acceptance':False,'systemd_executed':False,'tests_rerun':0,'production_writes':0,'database_opened':False,'b2_requests':0}
try:result=verify()
except BaseException as error:result={'status':'HOLD_EVIDENCE_VERIFICATION_INCOMPLETE','error_type':type(error).__name__,'reason':str(error) if isinstance(error,RuntimeError) else 'protected_evidence_read_failed','production_writes':0,'tests_rerun':0,'b2_requests':0}
print(json.dumps(result,sort_keys=True))
