"""Fixture-only ownership routing tests. Root ownership is explicitly modeled.
Actual UID/GID acceptance is reserved for the separate root audit.
"""
import ast,pathlib,sys,os,tempfile,unittest,types,hashlib
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import privileged_adoption as a
import workflow_common as w
TREE=ast.parse((P/'tests/privileged_adoption_probe.py').read_text())
CLASS=next(n for n in TREE.body if isinstance(n,ast.ClassDef) and n.name=='PrivilegedAdoptionTests')
METHOD=next(n for n in CLASS.body if isinstance(n,ast.FunctionDef) and n.name=='authority_sha')
NAMESPACE={'a':a,'w':w,'os':os};exec(compile(ast.Module(body=[METHOD],type_ignores=[]),'<authenticated-fixture-method>','exec'),NAMESPACE)
class AuthorityFixtureContract(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-authority-fixture-model-');self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name);self.source=self.root/'operation.json';self.source.write_bytes(b'{"synthetic":true}');self.source.chmod(0o600);self.fake=types.SimpleNamespace(source=self.source);self.directory=a._directory;self.read=a._read;self.same=types.FunctionType(a._same_path.__code__,dict(a.__dict__,_directory=a._directory));self.handles=[];self.calls=[]
  def directory(path,uid,gid):
   self.assertEqual((uid,gid),(0,0));self.calls.append(('directory',uid,gid));fd=self.directory(path,os.geteuid(),os.getegid());self.handles.append(fd);return fd
  def read(fd,name,uid,gid):
   self.assertEqual((uid,gid),(0,0));self.calls.append(('read',uid,gid));return self.read(fd,name,os.geteuid(),os.getegid())
  def same(path,fd,uid,gid):
   self.assertEqual((uid,gid),(0,0));self.calls.append(('lineage',uid,gid));return self.same(path,fd,os.geteuid(),os.getegid())
  self.enterContext(patch.object(a,'_directory',side_effect=directory));self.enterContext(patch.object(a,'_read',side_effect=read));self.enterContext(patch.object(a,'_same_path',side_effect=same));self.enterContext(patch.object(w,'WORKER_UID',996));self.enterContext(patch.object(w,'WORKER_GID',987))
 def digest(self):return NAMESPACE['authority_sha'](self.fake)
 def test_root_reader_exact_identity_domain(self):
  self.assertEqual(self.digest(),hashlib.sha256(self.source.read_bytes()).hexdigest());self.assertEqual([x[0] for x in self.calls],['directory','read','lineage'])
 def test_actor_reader_still_rejects_separate_owner(self):
  with self.assertRaisesRegex(w.Stop,'artifact_owner_or_size'):a.hashlib_file(self.source)
  self.assertEqual(self.digest(),hashlib.sha256(self.source.read_bytes()).hexdigest())
 def test_wrong_mode_still_rejected(self):
  self.source.chmod(0o644)
  with self.assertRaisesRegex(w.Stop,'source_owner_group_mode'):self.digest()
 def test_symlink_still_rejected(self):
  other=self.root/'real';self.source.rename(other);self.source.symlink_to(other.name)
  with self.assertRaises(OSError):self.digest()
 def test_wrong_owner_rejection_propagates_and_closes_directory(self):
  with patch.object(a,'_read',side_effect=w.Stop('source_owner_group_mode')):
   with self.assertRaisesRegex(w.Stop,'source_owner_group_mode'):self.digest()
  self.assertEqual(len(self.handles),1)
  with self.assertRaises(OSError):os.fstat(self.handles[0])
 def test_changed_authority_changes_digest(self):
  before=self.digest();self.source.write_bytes(b'{"synthetic":"changed"}');self.assertNotEqual(self.digest(),before)
 def test_three_original_assertions_use_authority_reader(self):
  names={'test_destination_substitution_race_fails_closed','test_root_adoption_rejects_uploader_substitution_before_handoff','test_uid_gid_transition_failure_is_not_success'}
  for method in CLASS.body:
   if isinstance(method,ast.FunctionDef) and method.name in names:
    text=ast.unparse(method);self.assertIn('self.authority_sha()',text);self.assertNotIn('a.hashlib_file(self.source)',text);names.remove(method.name)
  self.assertFalse(names)
 def test_real_root_suite_retains_assertions_and_adds_domain_regression(self):
  names=[n.name for n in CLASS.body if isinstance(n,ast.FunctionDef) and n.name.startswith('test_')];self.assertEqual(len(names),15);self.assertIn('test_actor_hash_rejects_root_authority',names)
if __name__=='__main__':unittest.main(verbosity=2)
