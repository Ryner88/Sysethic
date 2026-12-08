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
