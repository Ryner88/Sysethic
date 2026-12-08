"""Disposable Git fixtures and root-attestation data only; no production paths."""
import copy,hashlib,json,os,struct,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'components'))
import safe_git as g
import attested_deployment as a
class Fixture(unittest.TestCase):
 def setUp(self):
  old=os.umask(0o077);self.addCleanup(os.umask,old);self.temp=tempfile.TemporaryDirectory(prefix='sysethic-r4-security-');self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name);self.repo=self.root/'repo';self.repo.mkdir();(self.repo/'file').write_bytes(b'fixture\n');self.git('init','-q');self.git('add','.');self.git('-c','user.name=Fixture','-c','user.email=x@example.invalid','commit','-qm','synthetic')
 def git(self,*args):return subprocess.check_output(['/usr/bin/git','-C',str(self.repo),*args],env=g.environment(),stderr=subprocess.DEVNULL)
 def attestation(self):
  with g.Repository(self.repo) as r:
   commit=r.head();raw=r.obj('commit',commit);records=[]
   for mode,oid,path in r.tree(commit):
    data=r.obj('blob',oid);records.append({'path':path,'mode':mode,'git_blob_oid':oid,'sha256':a.sha(data),'size':len(data)})
  return {'format':a.FORMAT,'deployment_path':'/opt/saaoe','deployment_commit':commit,'tree_oid':raw.split(b'\n',1)[0][5:].decode(),'commit_object_sha256':a.sha(raw),'records':sorted(records,key=lambda r:r['path']),'authority':'approved_root_pinned_commit_verified_object_chain','untrusted_git_metadata_authorizes_nothing':True}
class Budgets(Fixture):
 def forest(self):
  for i in range(8):
   p=self.repo/'.git/refs'/('root'+str(i));p.mkdir()
   for j in range(8):(p/('child'+str(j))).mkdir()
 def test_prior_empty_directory_probe_rejected(self):
  self.forest()
  with patch.object(g,'MAX_REF_DIRECTORIES',16):
   with self.assertRaisesRegex(g.GitError,'git_ref_directory_budget'):g.Repository(self.repo)
 def test_global_entry_budget(self):
  self.forest()
  with patch.object(g,'MAX_REF_ENTRIES',16):
   with self.assertRaisesRegex(g.GitError,'git_ref_entry_budget'):g.Repository(self.repo)
 def test_global_byte_budget(self):
  with patch.object(g,'MAX_REF_BYTES',10):
   with self.assertRaisesRegex(g.GitError,'git_ref_byte_budget'):g.Repository(self.repo)
 def test_ref_deadline(self):
  with patch.object(g,'MAX_REF_SECONDS',-1):
   with self.assertRaisesRegex(g.GitError,'git_ref_deadline'):g.Repository(self.repo)
 def test_session_deadline(self):
  with g.Repository(self.repo) as repo:
   repo.session_deadline=0
   with self.assertRaisesRegex(g.GitError,'git_session_deadline'):repo.head()
 def test_command_budget(self):
  with g.Repository(self.repo) as repo,patch.object(g,'MAX_COMMANDS',1):
   repo.head()
   with self.assertRaisesRegex(g.GitError,'git_command_budget'):repo.head()
 def test_exact_directory_boundary(self):
  self.forest()
  with g.Repository(self.repo) as repo:count=repo.ref_budget['directories']
  with patch.object(g,'MAX_REF_DIRECTORIES',count):
   with g.Repository(self.repo):pass
  with patch.object(g,'MAX_REF_DIRECTORIES',count-1):
   with self.assertRaisesRegex(g.GitError,'git_ref_directory_budget'):g.Repository(self.repo)
 def test_depth_budget(self):
  with patch.object(g,'MAX_DEPTH',0):
   with self.assertRaisesRegex(g.GitError,'git_ref_depth'):g.Repository(self.repo)
 def test_existing_group_writable_policy_not_relaxed(self):
  (self.repo/'.git').chmod(0o775)
  with self.assertRaisesRegex(g.paths.InventoryError,'metadata_directory_owner_or_mode'):g.Repository(self.repo)
class Attestation(Fixture):
 def deployment(self,data=None):
  data=data or self.attestation();return a.Deployment(str(self.repo),data,expected_commit=data['deployment_commit'],uid=os.getuid(),gid=os.getgid())
 def test_attested_reader_treats_group_writable_git_as_data(self):
  data=self.attestation();(self.repo/'.git').chmod(0o775)
  with self.deployment(data) as d:self.assertTrue(d.clean())
 def test_no_repo_executable_paths(self):
  data=self.attestation();marker=self.root/'MARKER';hook=self.root/'hook';hook.write_text('#!/bin/sh\ntouch '+str(marker)+'\n');hook.chmod(0o700);self.git('config','core.fsmonitor',str(hook));self.git('config','filter.x.clean',str(hook));self.git('config','include.path',str(hook))
  with patch.object(subprocess,'Popen',side_effect=AssertionError('NO_SUBPROCESS')),self.deployment(data) as d:self.assertTrue(d.clean())
  self.assertFalse(marker.exists())
 def test_worktree_change_rejected(self):
  data=self.attestation();(self.repo/'file').write_bytes(b'evil\n')
  with self.deployment(data) as d:
   with self.assertRaisesRegex(a.DeploymentError,'tracked_content_or_mode_changed'):d.clean()
 def test_head_forgery_not_authority(self):
  data=self.attestation();(self.repo/'file').write_bytes(b'evil\n');(self.repo/'.git/HEAD').write_text(data['deployment_commit']+'\n')
  with self.deployment(data) as d:
   with self.assertRaises(a.DeploymentError):d.clean()
 def test_changed_head_rejected(self):
  data=self.attestation();(self.repo/'.git/HEAD').write_text('0'*40+'\n')
  with self.deployment(data) as d:
   with self.assertRaisesRegex(a.DeploymentError,'deployment_head_mismatch'):d.head()
 def test_staged_changes_rejected(self):
  data=self.attestation();(self.repo/'file').write_bytes(b'evil\n');self.git('add','file');(self.repo/'file').write_bytes(b'fixture\n')
  with self.deployment(data) as d:
   with self.assertRaisesRegex(a.DeploymentError,'index_attestation_mismatch'):d.clean()
 def test_index_assume_unchanged_does_not_hide_data(self):
  data=self.attestation();self.git('update-index','--assume-unchanged','file');(self.repo/'file').write_bytes(b'changed\n')
  with self.deployment(data) as d:
   with self.assertRaises(a.DeploymentError):d.clean()
 def test_index_checksum_and_unknown_version(self):
  data=(self.repo/'.git/index').read_bytes()
  with self.assertRaisesRegex(a.DeploymentError,'index_checksum'):a.parse_index(data[:-1]+bytes([data[-1]^1]))
  bad=data[:4]+struct.pack('>I',4)+data[8:-20];bad+=hashlib.sha1(bad).digest()
  with self.assertRaisesRegex(a.DeploymentError,'index_version_or_count'):a.parse_index(bad)
 def test_index_matches_native_fixture(self):
  data=self.attestation();self.assertEqual(a.parse_index((self.repo/'.git/index').read_bytes()),{r['path']:(r['mode'],r['git_blob_oid']) for r in data['records']})
 def test_tree_and_blob_interfaces(self):
  data=self.attestation()
  with self.deployment(data) as d:
   self.assertEqual(d.run(['cat-file','blob',data['records'][0]['git_blob_oid']]),b'fixture\n');self.assertIn(b'\tfile\0',d.run(['ls-tree','-rz',data['deployment_commit']]))
   with self.assertRaises(a.DeploymentError):d.run(['fetch'])
 def test_wrong_attestation_pin_rejected(self):
  p=self.root/'attestation';p.write_text(json.dumps(self.attestation()))
  with self.assertRaisesRegex(a.DeploymentError,'attestation_hash_changed'):a.load_attestation(str(p),'0'*64)
 def test_duplicate_attestation_keys(self):
  with self.assertRaisesRegex(a.DeploymentError,'duplicate_key'):a.no_duplicates([('x',1),('x',2)])
 def test_record_mutation_and_path_traversal(self):
  data=self.attestation()
  for path in ['../victim','/etc/passwd','.git/config','a/../file']:
   bad=copy.deepcopy(data);bad['records'][0]['path']=path
   with self.assertRaises(a.DeploymentError):a.validate(bad,data['deployment_commit'])
 def test_symlink_tracked_file_rejected(self):
  data=self.attestation();(self.repo/'file').unlink();(self.repo/'file').symlink_to('/etc/passwd')
  with self.deployment(data) as d:
   with self.assertRaises(OSError):d.clean()
 def test_symlink_git_data_rejected(self):
  data=self.attestation();p=self.repo/'.git/index';p.rename(self.root/'old-index');p.symlink_to(self.root/'old-index')
  with self.deployment(data) as d:
   with self.assertRaises(OSError):d.clean()
 def test_changed_identity_during_inspection(self):
  data=self.attestation();read=a.Deployment.read_path
  def swap(obj,name):
   result=read(obj,name);p=self.repo/name;p.rename(self.root/'retained');p.write_bytes(b'fixture\n');return result
  with self.deployment(data) as d,patch.object(a.Deployment,'read_path',swap):
   with self.assertRaisesRegex(a.DeploymentError,'tracked_identity_changed'):d.clean()
 def test_verification_deadline(self):
  with self.deployment() as d,patch.object(a,'MAX_SECONDS',-1):
   with self.assertRaisesRegex(a.DeploymentError,'deployment_deadline'):d.clean()
if __name__=='__main__':unittest.main(verbosity=2)
