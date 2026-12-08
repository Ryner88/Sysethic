"""Review-gated root finalizer. No capture/attestation/transport entry point.
Never run before independent implementation and sandbox acceptance records exist.
"""
import os,sys,stat,hashlib,json,re,datetime,time
from pathlib import Path
STAGE=Path('/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r2-20261203')
STORAGE=Path('/var/lib/saaoe-helper-rollbacks/coordinated-deployment-attestations-v1')
PYTHON_SHA='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
BOOT_METADATA=0
BOOT_DIRECTORIES=0
IO_BUDGET=None
BOOT_CEILING=128*1024*1024
BOOT_DEADLINE=None
class Reject(RuntimeError):pass
def require(v,code):
 if not v:raise Reject(code)
def account(amount,visits=0):
 global BOOT_METADATA,BOOT_DIRECTORIES
 require(type(amount) is int and amount>=0 and BOOT_METADATA+amount<=BOOT_CEILING,'bootstrap_metadata_budget')
 if BOOT_DEADLINE is not None:require(time.monotonic_ns()<=BOOT_DEADLINE,'bootstrap_original_deadline')
 if IO_BUDGET is not None:IO_BUDGET.charge('metadata',amount);IO_BUDGET.charge('directories',visits)
 BOOT_METADATA+=amount;BOOT_DIRECTORIES+=visits

def read(path,limit,*,private=True):
 global BOOT_METADATA,BOOT_DIRECTORIES
 path=Path(path);require(path.is_absolute() and '..' not in path.parts,'fixed_absolute_path');fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  for part in path.parts[1:-1]:
   account(512,1);child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd);info=os.fstat(child);require(info.st_uid==info.st_gid==0 and not info.st_mode&0o022,'root_parent_trust');require(not any(x.startswith('system.posix_acl_') for x in os.listxattr(child)),'root_parent_acl');os.close(fd);fd=child
  f=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
  try:
   account(512);before=os.fstat(f);require(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid)==(0,0) and before.st_nlink==1 and before.st_size<=limit and (stat.S_IMODE(before.st_mode)==0o600 if private else not before.st_mode&0o022),'root_file_metadata');account(before.st_size);raw=os.read(f,limit+1);sig=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_mtime_ns,s.st_ctime_ns);require(len(raw)==before.st_size and sig(before)==sig(os.fstat(f))==sig(os.stat(path.name,dir_fd=fd,follow_symlinks=False)),'root_file_substitution');return raw
  finally:os.close(f)
 finally:os.close(fd)
def parse(raw):
 def pairs(rows):
  out={}
  for k,v in rows:require(k not in out,'duplicate_json_key');out[k]=v
  return out
 require(len(raw)<=4*1024*1024,'json_limit');return json.loads(raw,object_pairs_hook=pairs)
def approvals():
 review=parse(read(STORAGE/'gate-readiness-r2-independent-acceptance.json',16384));runtime=parse(read(STORAGE/'gate-readiness-r2-runtime-acceptance.json',16384))
 require(set(review)=={'format','decision','candidate_manifest_sha256','review_evidence_sha256','reviewer_id','approved_at_utc'} and review['format']=='sysethic-independent-implementation-acceptance-v1' and review['decision']=='APPROVE_GATE_READINESS_R2','independent_review_required');require(set(runtime)=={'format','decision','candidate_manifest_sha256','rehearsal_evidence_sha256','reviewer_id','accepted_at_utc'} and runtime['format']=='sysethic-independent-runtime-acceptance-v1' and runtime['decision']=='ACCEPT_GATE_READINESS_R2_SANDBOX','runtime_acceptance_required')
 for value in (review['candidate_manifest_sha256'],review['review_evidence_sha256'],runtime['candidate_manifest_sha256'],runtime['rehearsal_evidence_sha256']):require(type(value) is str and re.fullmatch('[a-f0-9]{64}',value),'acceptance_digest')
 
 for record,key in ((review,'approved_at_utc'),(runtime,'accepted_at_utc')):
  require(type(record['reviewer_id']) is str and 0<len(record['reviewer_id'])<=128 and not any(ord(c)<32 for c in record['reviewer_id']),'acceptance_reviewer');stamp=datetime.datetime.fromisoformat(record[key]);require(stamp.utcoffset()==datetime.timedelta(0) and stamp<=datetime.datetime.now(datetime.timezone.utc),'acceptance_timestamp')
 require(runtime['candidate_manifest_sha256']==review['candidate_manifest_sha256'],'accepted_candidate_mismatch');return review['candidate_manifest_sha256']
def authenticate(expected):
 raw=read(STAGE/'SHA256SUMS',1024*1024);require(hashlib.sha256(raw).hexdigest()==expected,'candidate_manifest_mismatch');names=set();total=0
 for line in raw.decode('ascii').splitlines():
  digest,name=line.split('  ',1);require(re.fullmatch('[a-f0-9]{64}',digest) and name not in names and not name.startswith('/') and all(p not in {'','.','..'} for p in name.split('/')),'manifest_entry');names.add(name);require(len(names)<=2048,'manifest_count');data=read(STAGE/name,4*1024*1024);total+=len(data);require(total<=64*1024*1024 and hashlib.sha256(data).hexdigest()==digest,'component_identity')
 actual=set();dirs=0
 for base,folders,files in os.walk(STAGE,followlinks=False):
  dirs+=1;account(512+sum(len(name.encode())+32 for name in folders+files),1);require(dirs<=128 and len(Path(base).relative_to(STAGE).parts)<=16,'stage_traversal_budget');info=os.lstat(base);require(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700,'stage_directory')
  for name in folders+files:require(not (Path(base)/name).is_symlink(),'stage_symlink')
  actual.update(str((Path(base)/name).relative_to(STAGE)) for name in files)
 require(actual==names|{'SHA256SUMS'},'unexpected_stage_file')
def main():
 global BOOT_CEILING,BOOT_DEADLINE,IO_BUDGET
 require(os.geteuid()==os.getegid()==0 and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and sys.executable=='/usr/bin/python3.12','root_isolated_interpreter_required');require(Path(__file__)==STAGE/'operator_entry.py','fixed_stage_entry');require(len(sys.argv)==5 and sys.argv[1]=='finalize' and re.fullmatch('[a-f0-9]{32}',sys.argv[2]) and all(re.fullmatch('[a-f0-9]{64}',x) for x in sys.argv[3:]),'finalizer_arguments');require(sys.argv[2]!='133fedbee82d3ddfa7d4e7bd50339ebe','historical_operation_forbidden');require(not any(k.startswith('LD_') or k in {'PYTHONPATH','PYTHONHOME','BASH_ENV','ENV'} for k in os.environ),'environment_injection');os.environ.clear();os.environ.update(PATH='/usr/bin:/bin',HOME='/nonexistent',LANG='C',PYTHONDONTWRITEBYTECODE='1')
 # At most one MiB of header bootstrap was reserved by the prior root writer.
 header=read(STORAGE/(sys.argv[2]+'.capture-runtime.json'),65536);require(hashlib.sha256(header).hexdigest()==sys.argv[4],'runtime_header_hash');runtime_header=parse(header);origin=runtime_header['operation_budget'];require(runtime_header['operation_id']==sys.argv[2] and type(origin['used']['metadata']) is int and 0<=origin['used']['metadata']<=128*1024*1024 and type(origin['deadline_monotonic_ns']) is int,'runtime_header_budget');BOOT_CEILING=128*1024*1024-origin['used']['metadata']+1024*1024;BOOT_DEADLINE=origin['deadline_monotonic_ns'];account(0)
 require(hashlib.sha256(read(Path(sys.executable),16*1024*1024,private=False)).hexdigest()==PYTHON_SHA,'trusted_interpreter_pin');authenticate(approvals());sys.path.insert(0,str(STAGE/'components'))
 import completion_observer as observer,gate1_completion as completion,capture_evidence,workflow_common as w,capture_adapter,attestation_core as c
 runtime,b=observer.root_runtime(sys.argv[2],sys.argv[4]);b.charge('metadata',BOOT_METADATA);b.charge('directories',BOOT_DIRECTORIES);IO_BUDGET=b
 import completion_profile
 completion_profile.verify(b)
 recipient=read(Path('/run/credentials/'+completion_profile.UNIT+'/recipient.txt'),4096,private=False).decode('ascii').strip();require(recipient==w.CONTRACT['RECIPIENT'],'recipient_changed')
 authorization=None;authority=None;proof_fd=None
 try:
  # Fixed root only; no caller-supplied filesystem path is accepted.
  import broker_host
  authorization=broker_host.fixed_authorization(sys.argv[2],b);authority=observer.Authority(b,authorization,sys.argv[3]);claim=c.parse(authority.store._read(b.operation_id+'.finalizer-start.claim.json'));require(claim=={'operation_id':b.operation_id,'authorization_sha256':sys.argv[3],'runtime_sha256':sys.argv[4],'state':'FINALIZER_START_RESERVED_NO_RETRY'},'finalizer_operation_claim')
  import time
  while True:
   b.check()
   try:release=c.parse(authority.store._read(b.operation_id+'.finalizer-release.json'))
   except FileNotFoundError:time.sleep(.05);continue
   require(release=={'operation_id':b.operation_id,'pid':b.finalizer_identity['pid'],'invocation_id':b.finalizer_identity['invocation_id'],'authorization_sha256':sys.argv[3],'runtime_sha256':sys.argv[4]},'finalizer_release_binding');break
  versions=parse(read(STAGE/'test-fixtures/approved-application-inventory.json',65536))['versions'];proof=observer.observe(authority,runtime,versions);result=capture_evidence.publish(authority,proof);proof_fd=b.open(result['name'],c.F,dir_fd=authority.store.fd)
  b.charge('metadata',256*1024);recovery=capture_adapter.load_helper(capture_adapter.RECOVERY,capture_adapter.RECOVERY_SHA);previous=sys.modules.get('saaoe_recovery');sys.modules['saaoe_recovery']=recovery
  try:offhost=capture_adapter.load_helper('/usr/local/lib/saaoe/saaoe_offhost.py',w.CONTRACT['OFFHOST_SHA'])
  finally:
   if previous is None:sys.modules.pop('saaoe_recovery',None)
   else:sys.modules['saaoe_recovery']=previous
  result=completion.complete(authorization,sys.argv[3],proof_fd,result['sha256'],budget=b,offhost=offhost,context_check=authority.context);print(json.dumps(result,sort_keys=True))
 finally:
  if proof_fd is not None:b.close(proof_fd)
  if authorization is not None:b.close(authorization)
  if authority is not None:authority.close()
if __name__=='__main__':
 try:main()
 except BaseException as error:
  print(json.dumps({'status':'HOLD','error_type':type(error).__name__,'automatic_retry_authorized':False}));raise SystemExit(1)
