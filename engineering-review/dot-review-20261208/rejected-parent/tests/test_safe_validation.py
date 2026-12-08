import pathlib,sys,tempfile,os,unittest,hashlib
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import safe_validation as safe
import v3_semantics as original
import workflow_common as w
class Adapter(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name);self.file=self.root/'data';self.file.write_bytes(b'fixture');self.file.chmod(0o600);self.enterContext(patch.object(w,'WORKER_UID',os.getuid()));self.enterContext(patch.object(w,'WORKER_GID',os.getgid()))
 def test_original_code_objects_preserved(self):
  clone=safe.module()
  for name in ('validate_spec','validate_bundle','freshness','parse'):self.assertIs(getattr(clone,name).__code__,getattr(original,name).__code__)
 def test_private_globals_do_not_mutate_original(self):
  clone=safe.module();self.assertIs(clone.validate_bundle.__globals__['Path'],safe.SafePath);self.assertIs(original.Path,pathlib.Path)
 def test_each_clone_has_independent_globals(self):self.assertIsNot(safe.module().validate_spec.__globals__,safe.module().validate_spec.__globals__)
 def test_descriptor_hash_matches(self):self.assertEqual(safe.module().sha(self.file),hashlib.sha256(b'fixture').hexdigest())
 def test_data_read_matches(self):self.assertEqual(safe.read_data(self.file),b'fixture')
 def test_read_only_facade(self):
  with self.assertRaises(w.Stop):safe.SafePath(self.file).open('wb')
 def test_symlink_not_followed(self):
  alias=self.root/'alias';alias.symlink_to(self.file.name)
  with self.assertRaises(OSError):safe.module().sha(alias)
 def test_growth_is_bounded_then_rejected(self):
  with self.assertRaises(w.Stop):
   with safe.Stream(self.file) as stream:
    with self.file.open('ab') as writer:writer.write(b'injected')
    self.assertEqual(stream.read(),b'fixture');self.assertEqual(stream.read(),b'')
if __name__=='__main__':unittest.main(verbosity=2)
