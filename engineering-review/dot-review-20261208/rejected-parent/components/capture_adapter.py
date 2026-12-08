"""Trusted capture adapter. Supplies data only to the pinned helper's inventory probe."""
import argparse,hashlib,json,os,re,stat,subprocess,sys,types
from pathlib import Path
import inventory_reader as inventory
import safe_git
RECOVERY='/usr/local/lib/saaoe/saaoe_recovery.py'
RECOVERY_SHA='78af78eaadbbe22fbb57d106c69492af66b3026b588c7913e30ba3306b001ae7'
PYTHON='/usr/bin/python3.12'
METADATA_CODE=('import sys,json,importlib.metadata as m; '
 'print(json.dumps({"python":sys.version.split()[0],"packages":'
 'sorted((d.metadata["Name"],d.version) for d in m.distributions() '
 'if d.metadata["Name"])}))')
def require(ok,code):
 if not ok:raise inventory.InventoryError(code)
def load_helper(path,expected_sha256,*,uid=0,gid=0):
 p=Path(path);parent=inventory.open_directory(p.parent)
 try:data,_=inventory.read_file(parent,p.name,uid,gid,limit=65536)
 finally:os.close(parent)
 require(hashlib.sha256(data).hexdigest()==expected_sha256,'recovery_source_hash_changed')
 module=types.ModuleType('qualified_pinned_recovery');module.__file__=str(p)
 # This is pinned root-controlled helper source, never metadata or application code.
 exec(compile(data,str(p),'exec'),module.__dict__);return module
class InventoryProbe:
 def __init__(self,original,repo,expected):self.original=original;self.repo=str(Path(repo).resolve());self.expected=expected;self.calls=0;self.repository=None
 def check_output(self,args,**kwargs):
  if args==[PYTHON,'-B','-c',METADATA_CODE] and not kwargs:
   self.calls+=1;require(self.calls==1,'inventory_probe_repeated');return (json.dumps(self.expected['versions'])+'\n').encode()
  require(isinstance(args,list) and len(args)>=4 and args[:3]==['git','-C',self.repo] and args[3] in {'rev-parse','status','ls-tree','cat-file'} and not kwargs,'unexpected_helper_subprocess')
  if self.repository is None:self.repository=safe_git.Repository(self.repo)
  return self.repository.run(args[3:])
 def close(self):
  if self.repository is not None:self.repository.close();self.repository=None
def capture(database,repo,output,*,helper,inventory_snapshot):
 require(callable(inventory_snapshot),'inventory_reader_required');before=inventory_snapshot();output=Path(output)
 require(output.is_dir() and not list(output.iterdir()),'capture_output_not_empty')
 original=helper.subprocess;proxy=InventoryProbe(original,repo,before);helper.subprocess=proxy
 try:helper.backup(database,repo,output,PYTHON)
 finally:helper.subprocess=original;proxy.close()
 require(proxy.calls==1,'exact_inventory_probe_required');after=inventory_snapshot();require(before==after,'application_inventory_changed_during_capture')
 candidates=list(output.iterdir());require(len(candidates)==1,'single_capture_bundle_required');bundle=candidates[0];manifest=json.loads((bundle/'manifest.json').read_bytes());require(manifest.get('versions')==before['versions'],'manifest_application_inventory_mismatch')
 return {'bundle_path':str(bundle),'packages_sha256':before['packages_sha256'],'metadata_sha256':before['metadata_sha256'],'distribution_count':before['distribution_count']}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--database',required=True);p.add_argument('--repo',required=True);p.add_argument('--output',required=True);args=p.parse_args()
 require(sys.flags.isolated and sys.flags.no_site and sys.executable==PYTHON and os.geteuid()==996 and os.getegid()==987,'isolated_service_identity_required')
 require(args.database=='/opt/saaoe/data/saaoe.db' and args.repo=='/opt/saaoe','capture_source_binding')
 require(re.fullmatch(r'/var/lib/saaoe-backups/\.qualification-[a-f0-9]{32}/capture',args.output) is not None,'capture_output_binding')
 helper=load_helper(RECOVERY,RECOVERY_SHA)
 capture(args.database,args.repo,args.output,helper=helper,inventory_snapshot=inventory.production_inventory)
if __name__=='__main__':
 try:main()
 except BaseException as error:
  if isinstance(error,SystemExit):raise
  # No untrusted metadata, paths or exception text on the journal stream.
  print(json.dumps({'status':'HOLD','error_type':type(error).__name__,'automatic_retry_authorized':False}),file=sys.stderr);raise SystemExit(1)


class AttestedInventoryProbe:
 """Data-only substitute for the pinned helper's exact two subprocess forms."""
 def __init__(self,repo,expected,view):self.repo=str(Path(repo));self.expected=expected;self.view=view;self.calls=0
 def check_output(self,args,**kwargs):
  require(not kwargs,'unexpected_attested_helper_options')
  if args==[PYTHON,'-B','-c',METADATA_CODE]:
   self.calls+=1;require(self.calls==1,'inventory_probe_repeated');return (json.dumps(self.expected['versions'])+'\n').encode()
  require(type(args) is list and len(args)>=4 and args[:3]==['git','-C',self.repo],'unexpected_attested_helper_subprocess')
  return self.view.run(args[3:])

class PreserveAttestedPartial:
 """Never delete evidence from the helper's failed pending bundle."""
 def __init__(self,original,output):self.original=original;self.output=Path(output);self.retained=[]
 def copyfile(self,*args,**kwargs):return self.original.copyfile(*args,**kwargs)
 def rmtree(self,path,*args,**kwargs):
  p=Path(path);require(not args and not kwargs and p.parent==self.output and p.name.startswith('.pending-'),'unexpected_helper_cleanup')
  require(not p.is_symlink() and p.is_dir(),'uncertain_pending_bundle_state');self.retained.append(str(p))
  # No deletion, repair, replacement or retry. The caller records the failure.

class BoundSourceSQLite:
 """Bind the actual SQLite source connection to the authorized open inode.
 Never substitutes an arbitrary path, checkpoint, retry or second backup call.
 """
 def __init__(self,original,view):self.original=original;self.view=view;self.source_opened=False;self.backups=0;self.expected=view.doc['deployment']['source_database']
 def __getattr__(self,name):return getattr(self.original,name)
 def _fds(self):
  import fcntl
  result={};b=self.view.b;b.charge('directories',1);b.charge('fds',1)
  try:
   names=os.listdir('/proc/self/fd');require(len(names)<=64,'capture_process_descriptor_limit')
   for name in names:
    require(name.isdigit(),'capture_kernel_descriptor_name');fd=int(name)
    try:
     info=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFL)
    except OSError as error:
     if error.errno==9:continue
     raise
    b.st();result[fd]=(info,flags)
  finally:b._counts['fds']-=1
  return result
 def identity(self,info):return(info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))
 def connect(self,path,*args,**kwargs):
  if self.source_opened:return self.original.connect(path,*args,**kwargs)
  expected=self.view.doc['deployment']['source_database'];uri=Path(expected['path']).as_uri()+'?mode=ro';require(path==uri and not args and kwargs=={'uri':True},'capture_source_connect_contract');identity=(expected['device'],expected['inode'],expected['uid'],expected['gid'],int(expected['mode'],8));before=self._fds()
  require(not any(stat.S_ISREG(s.st_mode) and self.identity(s)==identity and not flags&getattr(os,'O_PATH',0) for s,flags in before.values()),'preexisting_source_connection')
  connection=self.original.connect(path,uri=True)
  try:
   connection.execute('PRAGMA schema_version').fetchone();after=self._fds();matches=[fd for fd,(info,flags) in after.items() if fd not in before and stat.S_ISREG(info.st_mode) and self.identity(info)==identity and flags&os.O_ACCMODE==os.O_RDONLY and not flags&getattr(os,'O_PATH',0)]
   require(len(matches)==1,'source_native_open_inode_mismatch');fd=matches[0];self.source_opened=True;self.view.source_connection_witness={'device':identity[0],'inode':identity[1],'uid':identity[2],'gid':identity[3],'mode':expected['mode'],'native_descriptor':fd,'contents_read_by_checker':False,'scope':'connection_identity_at_backup_not_persistent_open_descriptor'};return BoundSourceConnection(connection,self,fd,identity)
  except BaseException:connection.close();raise
class BoundSourceConnection:
 def __init__(self,connection,guard,fd,identity):self.connection=connection;self.guard=guard;self.fd=fd;self.identity=identity
 def __getattr__(self,name):return getattr(self.connection,name)
 def backup(self,destination,*args,**kwargs):
  require(self.guard.backups==0 and not args and set(kwargs)=={'pages','progress','sleep'} and kwargs['pages']==256 and callable(kwargs['progress']) and kwargs['sleep']==0.1,'single_sqlite_backup_required')
  self.guard.view.check();require(self.guard.identity(os.fstat(self.fd))==self.identity,'source_connection_changed');original_progress=kwargs['progress']
  def checked_progress(status,remaining,total):
   self.guard.view.check();result=original_progress(status,remaining,total);self.guard.view.check();return result
  guarded=dict(kwargs,progress=checked_progress);self.guard.backups+=1;self.guard.view.sqlite_backup_calls=self.guard.backups;result=self.connection.backup(destination,**guarded);self.guard.view.check();require(self.guard.identity(os.fstat(self.fd))==self.identity and self.guard.identity(os.stat(self.guard.expected['path'],follow_symlinks=False))==self.identity,'source_connection_changed');return result
 def close(self):self.connection.close()

def capture_with_attested_view(database,repo,output,*,helper,inventory_snapshot,view):
 """Authorized-bootstrap API only; no CLI or authority-creation capability.
 Caller must have consumed the exact root capture authorization. `view` validates
 the independent reference and requires both phase permissions. No legacy Git
 fallback is permitted for this entry point.
 """
 from attested_release import AttestedRelease
 require(type(view) is AttestedRelease and str(Path(repo))==view.root,'authenticated_release_view_required');require(str(Path(database))==view.doc['deployment']['source_database']['path'],'attested_source_database_path');before=inventory_snapshot();output=Path(output);require(output.is_dir() and not list(output.iterdir()),'capture_output_not_empty')
 proxy=AttestedInventoryProbe(repo,before,view);original=helper.subprocess;original_shutil=helper.shutil;original_sqlite=helper.sqlite3;source_sqlite=BoundSourceSQLite(original_sqlite,view);preserver=PreserveAttestedPartial(original_shutil,output)
 view.b.charge('fds',8) # Conservative native-helper FD reservation, held across all calls.
 try:
  helper.subprocess=proxy;helper.shutil=preserver;helper.sqlite3=source_sqlite
  helper.backup(database,repo,output,PYTHON);require(source_sqlite.backups==1,'single_sqlite_backup_required');view.finish()
  require(proxy.calls==1,'exact_inventory_probe_required');after=inventory_snapshot();require(before==after,'application_inventory_changed_during_capture');candidates=list(output.iterdir());require(len(candidates)==1,'single_capture_bundle_required');bundle=candidates[0];manifest=json.loads((bundle/'manifest.json').read_bytes());require(manifest['versions']==before['versions'] and manifest['commit']==view.doc['reference']['commit'],'attested_manifest_binding');require(manifest['release_files']=={r['path']:r['sha256'] for r in view.doc['release_reference']['members']},'attested_release_manifest_mismatch')
  return {'bundle_path':str(bundle),'packages_sha256':before['packages_sha256'],'metadata_sha256':before['metadata_sha256'],'distribution_count':before['distribution_count'],'deployment_records':len(view.doc['records']),'sqlite_backup_calls':source_sqlite.backups,'source_open_inode':view.source_connection_witness,'git_subprocesses':0,'atomic_consistency':False,'authority_scope':'external_bootstrap_required'}
 except BaseException:view.failed=True;view.b.abort();raise
 finally:helper.subprocess=original;helper.shutil=original_shutil;helper.sqlite3=original_sqlite;view.b._counts['fds']-=8;view.close()
