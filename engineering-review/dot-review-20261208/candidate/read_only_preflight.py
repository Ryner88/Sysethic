"""Prepared root read-only audit. No authority, captures, units or B2 requests.
Runs only from an operator-authenticated private copy or accepted root staging.
Produces new /tmp evidence. The complete capture authorization remains separate.
"""
import os,sys,json,hashlib,time,datetime,stat,subprocess,tempfile,select
from pathlib import Path
P=Path(__file__).resolve().parent
sys.path.insert(0,str(P/'components'))
import attestation_core as c
import deployment_identity as location
import capture_session as session
import workflow_common as w
from readiness_checks import capacity,release_allowlist
REFERENCE_SHA='fabf9805676c6f8992a5a375a5c84f9ec5c262d9433f7fdcb74fa0d15968a9ea'
def state():
 env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C'}
 from startup_launcher import held
 fd,_=held(Path('/usr/bin/systemctl'),'37ec607113f55f1b385b4fa75588a43402aec0de57927500763b267713f10f63',4*1024*1024)
 try:r=subprocess.run(['/proc/self/fd/'+str(fd),'show','saaoe.service','-p','ActiveState','-p','MainPID','-p','NRestarts','-p','InvocationID'],env=env,pass_fds=(fd,),capture_output=True,timeout=5,check=True)
 finally:os.close(fd)
 return dict(line.split('=',1) for line in r.stdout.decode().splitlines())
def run():
 c.require(os.geteuid()==os.getegid()==0 and sys.flags.isolated and sys.flags.no_site,'root_isolation_required');raw=(P/'test-fixtures/offline-object-reference.json').read_bytes();c.require(c.sha(raw)==REFERENCE_SHA,'independent_reference_hash');reference=c.parse(raw);c.require(reference['commit']=='a9e4ed59ae91d9964e5a5d1d7f8a2c44536222cb' and reference['tree_oid']=='49bb2f0aa1e678197e3d359d8abdc3f5ccadcfd6' and len(reference['records'])==8191,'independent_reference_identity');before=state();c.require(before['ActiveState']=='active' and before['NRestarts']=='0' and int(before['MainPID'])>1,'source_service_health')
 rows=[]
 for entry in reference['records']:
  mode=entry['mode'];row={'path':entry['path'],'kind':'symlink' if mode=='120000' else 'file','git_mode':mode,'git_blob_oid':entry['git_oid'],'sha256':entry['sha256'],'size_bytes':entry['size_bytes']}
  if mode=='120000':
   target=session.TRACKED_LINKS[row['path']];row.update(target_utf8=target,target_policy='approved-external-data-leaf' if target.startswith('/') else 'approved-internal-data-leaf')
  rows.append(row)
 b=session.worker_budget('0'*32)
 with b.session('preflight'):
  deployment=c.Verifier('/opt/saaoe',rows,link_policy=session.TRACKED_LINKS,excluded_subtrees=('venv','.cache','data'),budget=b,expected_location=location.APPROVED_LOCATION).verify()
 # Above exclusions apply only to this tracked-reference inspection. They are
 # not a namespace-policy approval; the capture verifier keeps its strict policy.
 db=Path(w.PRODUCTION['database_path']);chain=c.open_root(str(db.parent),b);fd=None;witness=None
 try:
  fd=b.open(db.name,c.F,dir_fd=chain[-1][2]);info=os.fstat(fd);c.require(stat.S_ISREG(info.st_mode) and (info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))==(64770,572213,996,987,0o600),'database_identity_changed');c.check_lineage(chain,b);pid=int(before['MainPID']);pidfd=os.pidfd_open(pid);poll=select.poll();poll.register(pidfd,select.POLLIN)
  try:
   deadline=time.monotonic()+5
   while time.monotonic()<deadline and witness is None:
    c.require(not poll.poll(0),'source_process_exited');names=os.listdir('/proc/'+str(pid)+'/fd');c.require(len(names)<=1024,'source_fd_count')
    for name in names:
     try:
      flags=[line.split(':',1)[1].strip() for line in Path('/proc/'+str(pid)+'/fdinfo/'+name).open('r').read(16384).splitlines() if line.startswith('flags:')];c.require(len(flags)==1,'source_fdinfo');s=os.stat('/proc/'+str(pid)+'/fd/'+name)
      if (s.st_dev,s.st_ino)==(info.st_dev,info.st_ino) and not int(flags[0],8)&getattr(os,'O_PATH',0):witness={'pid':pid,'service_invocation':before['InvocationID'],'descriptor_number':int(name),'device':s.st_dev,'inode':s.st_ino,'observation':'kernel_proc_fd_metadata_only','contents_read':False};break
     except FileNotFoundError:continue
    if witness is None:time.sleep(.02)
  finally:os.close(pidfd)
  after=state();c.require(after==before,'source_service_changed');wal=Path(str(db)+'-wal');wal_bytes=0
  try:
   entry=wal.lstat();c.require(stat.S_ISREG(entry.st_mode) and (entry.st_uid,entry.st_gid)==(996,987),'wal_type_or_owner');wal_bytes=entry.st_size
  except FileNotFoundError:pass
  # Conservatively use all tracked source bytes as a release upper bound if a
  # separately authenticated 36-file manifest is not supplied; never guess a
  # smaller release allocation from package counts.
  approved_release={r['path']:r for r in rows if r['kind']=='file'}
  source_helper=(P/'test-fixtures/saaoe_recovery.py').read_bytes();c.require(c.sha(source_helper)==session.adapter.RECOVERY_SHA,'release_allowlist_source_pin')
  release_names=release_allowlist(source_helper,session.adapter.RECOVERY_SHA);c.require(len(release_names)==36 and release_names<=approved_release.keys(),'release_reference_count');release_size=sum(approved_release[n]['size_bytes'] for n in release_names);v=os.statvfs('/var/lib/saaoe-backups');storage=capacity(database_bytes=info.st_size,wal_bytes=wal_bytes,release_member_bytes=release_size,available_bytes=v.f_bavail*v.f_frsize,total_filesystem_bytes=v.f_blocks*v.f_frsize,available_inodes=v.f_favail)
  link=Path('/opt/saaoe/venv/lib64');link_info=link.lstat();c.require(stat.S_ISLNK(link_info.st_mode),'untracked_link_type');link_policy={'path':str(link),'target_text':os.readlink(link),'uid':link_info.st_uid,'gid':link_info.st_gid,'followed':False,'approval':'NOT_ESTABLISHED_BY_THIS_AUDIT'}
  return {'status':'READ_ONLY_PREFLIGHT_OBSERVATIONS_NOT_CAPTURE_AUTHORIZATION','observed_at_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'service':after,'deployment':deployment,'namespace_exclusions_inspection_only':['venv','.cache','data'],'untracked_link':link_policy,'release_file_hashes':{n:approved_release[n]['sha256'] for n in sorted(release_names)},'release_files':36,'database':{'device':info.st_dev,'inode':info.st_ino,'uid':info.st_uid,'gid':info.st_gid,'bytes':info.st_size,'contents_read':False},'source_open_inode_observation':witness,'source_binding_status':'OBSERVED_REQUIRES_FRESH_ACCEPTANCE' if witness else 'UNVERIFIED_NO_OPEN_DESCRIPTOR_OBSERVED','capacity':storage,'atomic_consistency':False,'production_operations':0,'services_started':0,'b2_requests':0}
 finally:
  if fd is not None:b.close(fd)
  for _,_,parent,_ in reversed(chain):b.close(parent)
if __name__=='__main__':
 evidence=Path(tempfile.mkdtemp(prefix='sysethic-fresh-preflight-'));evidence.chmod(0o700)
 try:result=run()
 except BaseException as error:result={'status':'HOLD','error_type':type(error).__name__,'reason':str(error) if isinstance(error,c.Reject) else 'read_only_audit_incomplete','production_operations':0,'services_started':0,'b2_requests':0}
 path=evidence/'result.json';path.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');path.chmod(0o600);manifest=hashlib.sha256(path.read_bytes()).hexdigest()+'  result.json\n';(evidence/'SHA256SUMS').write_text(manifest);(evidence/'SHA256SUMS').chmod(0o600);print(json.dumps({'status':result['status'],'evidence':str(evidence),'manifest_sha256':hashlib.sha256(manifest.encode()).hexdigest(),'production_operations':0,'services_started':0,'b2_requests':0}))
