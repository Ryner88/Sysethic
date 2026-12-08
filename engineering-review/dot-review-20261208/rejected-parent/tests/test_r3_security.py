"""R3 regressions: disposable repositories and metadata only, no network."""
import hashlib,os,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'components'))
import inventory_reader as reader
import safe_git
class HeaderFraming(unittest.TestCase):
 def parse(self,text):return reader.parse_distribution(text.encode())
 def test_original_unicode_budget_bypass(self):
  for suffix in ['X: y\n'*2100,'License: x\n'+' x\n'*1800,'License: x\n'+(' '+'x'*10000+'\n')*20]:
   with self.subTest(shape=len(suffix)),self.assertRaisesRegex(reader.InventoryError,'metadata_header_separator'):
    self.parse('Name: X\nVersion: 1\nX: z\u2028\u2028\n'+suffix+'\n')
 def test_unicode_separator_variants(self):
  for separator in '\v\f\x1c\x1d\x1e\x85\u2028\u2029':
   with self.subTest(separator=repr(separator)),self.assertRaisesRegex(reader.InventoryError,'metadata_header_separator'):
    self.parse('Name: X\nVersion: 1\nX: a'+separator+separator+'\nX: b\n\n')
 def test_supported_newlines_and_exact_logical_boundary(self):
  for newline in ['\n','\r\n']:
   text=newline.join(['Name: X','Version: 1']+['Classifier: x']*510+['',''])
   self.assertEqual(self.parse(text),('X','1'))
   with self.assertRaisesRegex(reader.InventoryError,'metadata_header_count'):self.parse(text.replace(newline+newline,newline+'Classifier: x'+newline+newline))
 def test_mixed_lf_crlf_consistent(self):self.assertEqual(self.parse('Name: X\r\nVersion: 1\nLicense: x\r\n continuation\n\n'),('X','1'))
 def test_lone_cr_rejected(self):
  for text in ['Name: X\rVersion: 1\r','Name: X\nVersion: 1\n\nbody\rline']:
   with self.assertRaisesRegex(reader.InventoryError,'metadata_lone_cr'):self.parse(text)
 def test_body_unicode_not_header_framing(self):self.assertEqual(self.parse('Name: X\nVersion: 1\n\nbody\u2028\u2029\x85'),('X','1'))
 def test_continuation_boundary(self):
  self.assertEqual(self.parse('Name: X\nVersion: 1\nLicense: x\n'+' x\n'*1792+'\n'),('X','1'))
  with self.assertRaisesRegex(reader.InventoryError,'metadata_continuation_count'):self.parse('Name: X\nVersion: 1\nLicense: x\n'+' x\n'*1793+'\n')
 def test_physical_boundary(self):
  with patch.object(reader,'MAX_HEADERS',3000):
   self.assertEqual(self.parse('Name: X\nVersion: 1\n'+'Classifier: x\n'*2046+'\n'),('X','1'))
   with self.assertRaisesRegex(reader.InventoryError,'metadata_physical_header_count'):self.parse('Name: X\nVersion: 1\n'+'Classifier: x\n'*2047+'\n')
 def test_folded_field_bound(self):
  with self.assertRaisesRegex(reader.InventoryError,'metadata_folded_field_size'):self.parse('Name: X\nVersion: 1\nLicense: x\n'+(' '+'x'*10000+'\n')*14+'\n')
 def test_ambiguous_continuation_rejected(self):
  for text in [' continuation\nName: X\nVersion: 1\n','Name: X\nVersion: 1\nbad header\n']:
   with self.assertRaises(reader.InventoryError):self.parse(text)
class Namespace(unittest.TestCase):
 def setUp(self):
  old=os.umask(0o077);self.addCleanup(os.umask,old);self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-r3-namespace-');self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.site=self.root/'site';self.site.mkdir();self.add('A');self.add('B')
 def add(self,name):
  p=self.site/(name+'.dist-info');p.mkdir();(p/'METADATA').write_text('Name: '+name+'\nVersion: 1\n\n')
 def read(self,**kw):return reader.read_inventory(str(self.site),uid=os.getuid(),gid=os.getgid(),python_version='3.12.3',**kw)
 def mutation(self,kind):
  p=self.site/'A.dist-info'
  if kind=='add':self.add('C')
  elif kind=='remove':shutil.rmtree(p)
  elif kind=='rename':p.rename(self.site/'renamed.dist-info')
  elif kind=='content':(p/'METADATA').write_text('Name: A\nVersion: 2\n\n')
  elif kind=='file_replace':q=p/'NEW';q.write_bytes((p/'METADATA').read_bytes());q.replace(p/'METADATA')
  elif kind=='directory_replace':p.rename(self.root/'retained');self.add('A')
  elif kind=='symlink':p.rename(self.root/'retained');p.symlink_to(self.root/'retained',target_is_directory=True)
 def test_every_hook_phase_and_mutation(self):
  for phase in ['metadata_read','scan_complete','second_pass_complete']:
   for kind in ['add','remove','rename','content','file_replace','directory_replace','symlink']:
    with self.subTest(phase=phase,kind=kind):
     # One fresh independent fixture per deterministic injection.
     shutil.rmtree(self.site);self.site.mkdir();shutil.rmtree(self.root/'retained',ignore_errors=True);self.add('A');self.add('B');done=[]
     def hook(event,name):
      if event==phase and not done:done.append(True);self.mutation(kind)
     with self.assertRaises((reader.InventoryError,OSError)):self.read(hook=hook)
 def test_original_late_addition_during_second_pass(self):
  original=reader.read_file;calls=[]
  def replacement(*a,**kw):
   result=original(*a,**kw);calls.append(1)
   if len(calls)==5:self.add('C')
   return result
  with patch.object(reader,'read_file',replacement):
   with self.assertRaisesRegex(reader.InventoryError,'metadata_root_changed'):self.read()
 def test_stable_inventory_deterministic(self):self.assertEqual(self.read(),self.read())
class GitIsolation(unittest.TestCase):
 def setUp(self):
  old=os.umask(0o077);self.addCleanup(os.umask,old);self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-r3-git-');self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.repo=self.root/'repo';self.repo.mkdir();self.file=self.repo/'tracked';self.file.write_text('original\n');self.git('init','-q');self.git('add','.');self.git('-c','user.name=Fixture','-c','user.email=x@example.invalid','commit','-qm','synthetic');self.marker=self.root/'EXECUTED';self.payload=self.root/'payload';self.payload.write_text('#!/bin/sh\ntouch '+str(self.marker)+'\n');self.payload.chmod(0o700)
 def git(self,*args):return subprocess.check_output(['/usr/bin/git','-C',str(self.repo),*args],env=safe_git.environment(),stderr=subprocess.DEVNULL)
 def clean(self):
  with safe_git.Repository(self.repo) as repo:return repo.clean()
 def test_trusted_binary_identity(self):self.assertEqual(safe_git.check_binary(),safe_git.GIT_SHA256)
 def test_original_fsmonitor_no_execution(self):
  self.git('config','core.fsmonitor',str(self.payload));self.assertTrue(self.clean());self.assertFalse(self.marker.exists())
 def test_hooks_and_pager_no_execution(self):
  self.git('config','core.hooksPath',str(self.root));self.git('config','core.pager',str(self.payload));self.assertTrue(self.clean());self.assertFalse(self.marker.exists())
 def test_repository_config_executable_attacks(self):
  for key,value in [('filter.evil.clean',str(self.payload)),('diff.external',str(self.payload)),('credential.helper','!'+str(self.payload)),('core.sshCommand',str(self.payload)),('include.path',str(self.payload)),('extensions.worktreeConfig','true'),('core.alternateRefsCommand',str(self.payload))]:
   with self.subTest(key=key):
    baseline=(self.repo/'.git/config').read_bytes();self.git('config',key,value)
    try:
     with self.assertRaises(safe_git.GitError):self.clean()
     self.assertFalse(self.marker.exists())
    finally:(self.repo/'.git/config').write_bytes(baseline)
 def test_environment_configuration_injection_ignored(self):
  with patch.dict(os.environ,{'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'core.fsmonitor','GIT_CONFIG_VALUE_0':str(self.payload),'GIT_CONFIG_GLOBAL':str(self.payload),'GIT_CONFIG_PARAMETERS':"'core.fsmonitor'='"+str(self.payload)+"'",'GIT_EXEC_PATH':str(self.root),'GIT_ALTERNATE_OBJECT_DIRECTORIES':str(self.root),'PYTHONPATH':str(self.root)}):self.assertTrue(self.clean())
  self.assertFalse(self.marker.exists())
 def test_config_include_rejected_without_execution(self):
  self.git('config','include.path',str(self.payload))
  with self.assertRaisesRegex(safe_git.GitError,'configuration_unsupported'):self.clean()
  self.assertFalse(self.marker.exists())
 def test_tracked_dirty_detected(self):self.file.write_text('modified\n');self.assertFalse(self.clean())
 def test_assume_unchanged_does_not_hide_dirty_file(self):self.git('update-index','--assume-unchanged','tracked');self.file.write_text('modified\n');self.assertFalse(self.clean())
 def test_staged_change_detected(self):self.file.write_text('modified\n');self.git('add','.');self.assertFalse(self.clean())
 def test_deleted_file_detected(self):self.file.unlink();self.assertFalse(self.clean())
 def test_untracked_ignored_as_original_contract(self):(self.repo/'untracked').write_text('x');self.assertTrue(self.clean())
 def test_crlf_raw_content_is_conservative(self):self.git('config','core.autocrlf','true');self.file.write_bytes(b'original\r\n');self.assertFalse(self.clean())
 def test_object_and_tree_output_exact(self):
  with safe_git.Repository(self.repo) as repo:
   head=repo.run(['rev-parse','HEAD']).strip().decode();self.assertEqual(repo.run(['ls-tree','-rz',head]),self.git('ls-tree','-rz',head));oid=self.git('rev-parse','HEAD:tracked').strip().decode();self.assertEqual(repo.run(['cat-file','blob',oid]),b'original\n')
 def test_commands_strict_allowlist(self):
  with safe_git.Repository(self.repo) as repo:
   for args in [['status'],['fetch'],['config','x'],['cat-file','--filters','HEAD:tracked']]:
    with self.assertRaises(safe_git.GitError):repo.run(args)
 def test_native_calls_never_status_or_diff(self):
  original=safe_git.native;seen=[]
  def inspect(args,*a,**kw):seen.append(args);return original(args,*a,**kw)
  with patch.object(safe_git,'native',inspect):self.assertTrue(self.clean())
  self.assertFalse(any(x in {'status','diff','--filters','--textconv'} for args in seen for x in args))
 def test_alternate_object_store_rejected(self):
  p=self.repo/'.git/objects/info/alternates';p.write_text(str(self.root)+'\n')
  with self.assertRaisesRegex(safe_git.GitError,'alternates_unsupported'):self.clean()
 def test_partial_clone_rejected(self):
  (self.repo/'.git/objects/pack/fake.promisor').write_text('')
  with self.assertRaisesRegex(safe_git.GitError,'promisor_unsupported'):self.clean()
 def test_git_directory_symlink_rejected(self):
  d=self.repo/'.git';d.rename(self.root/'retained');d.symlink_to(self.root/'retained',target_is_directory=True)
  with self.assertRaises(OSError):self.clean()
 def test_tracked_symlink_rejected(self):
  self.file.unlink();self.file.symlink_to('/etc/passwd');self.git('add','tracked');self.git('-c','user.name=Fixture','-c','user.email=x@example.invalid','commit','-qm','synthetic link')
  with self.assertRaisesRegex(safe_git.GitError,'tracked_type_unsupported'):self.clean()
 def test_git_config_mutation_rejected(self):
  with safe_git.Repository(self.repo) as repo:
   self.git('config','user.name','Changed')
   with self.assertRaisesRegex(safe_git.GitError,'repository_changed'):repo.clean()
 def test_wrong_git_hash_rejected(self):
  with patch.object(safe_git,'GIT_SHA256','0'*64):
   with self.assertRaisesRegex(safe_git.GitError,'binary_hash'):safe_git.check_binary()
 def test_git_ownership_rejected(self):
  original=Path.lstat
  def untrusted(p,*a,**kw):
   s=original(p,*a,**kw)
   if str(p)==safe_git.GIT:
    fields=list(s);fields[4]=996;return os.stat_result(fields)
   return s
  with patch.object(Path,'lstat',untrusted):
   with self.assertRaisesRegex(safe_git.GitError,'parent_trust'):safe_git.check_binary()
 def test_readonly_git_metadata_unchanged(self):
  def inventory():return {str(p.relative_to(self.repo)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.repo/'.git').rglob('*') if p.is_file()}
  before=inventory();self.assertTrue(self.clean());self.assertEqual(before,inventory())
if __name__=='__main__':unittest.main(verbosity=2)
