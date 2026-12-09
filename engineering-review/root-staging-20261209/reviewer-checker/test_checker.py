import pathlib,tempfile,os,hashlib,importlib.util,time,unittest,sys
from unittest.mock import patch
R=pathlib.Path(__file__).resolve().parent;spec=importlib.util.spec_from_file_location('checker',R/'authenticate_exact_r3.py');c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
class Fixtures(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(dir=R);self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name);self.root.chmod(0o700);self.data=b'reviewer fixture only';self.digest=hashlib.sha256(self.data).hexdigest();raw=b''
  for i in range(415):
   name=f'{i:03}.bin';p=self.root/name;p.write_bytes(self.data);p.chmod(0o600);raw+=(self.digest+'  '+name+'\n').encode()
  (self.root/'SHA256SUMS').write_bytes(raw);(self.root/'SHA256SUMS').chmod(0o600);walk=c.walk
  self.enterContext(patch.multiple(c,TARGET=self.root,PIN=hashlib.sha256(raw).hexdigest(),ROOT_UID=os.geteuid(),ROOT_GID=os.getegid(),START=time.monotonic(),READ_BYTES=0,VISITS=0))
  self.enterContext(patch.object(c,'walk',side_effect=lambda path,trusted=False:walk(path,False) if path==self.root else walk(path,trusted)))
 def test_valid_two_pass_read_only(self):
  with patch.object(c.os,'write',side_effect=AssertionError('write forbidden')),patch.object(c.os,'fsync',side_effect=AssertionError('fsync forbidden')),patch.object(c.os,'mkdir',side_effect=AssertionError('mkdir forbidden')):
   result=c.inspect()
  self.assertTrue(result['root_staging_authenticated']);self.assertEqual(result['total_files'],416);self.assertEqual(result['read_passes'],2)
 def test_bad_hash_rejected(self):
  (self.root/'000.bin').write_bytes(b'changed')
  with self.assertRaisesRegex(RuntimeError,'component_hash'):c.inspect()
 def test_symlink_rejected(self):
  p=self.root/'000.bin';p.unlink();p.symlink_to(self.root/'001.bin')
  with self.assertRaises(OSError):c.inspect()
 def test_extra_entry_rejected(self):
  p=self.root/'unexpected';p.write_bytes(b'x');p.chmod(0o600)
  with self.assertRaisesRegex(RuntimeError,'namespace_mismatch'):c.inspect()
 def test_wrong_file_mode(self):
  (self.root/'000.bin').chmod(0o644)
  with self.assertRaisesRegex(RuntimeError,'file_metadata'):c.inspect()
 def test_deadline_rejects(self):
  c.START-=241
  with self.assertRaisesRegex(RuntimeError,'deadline'):c.inspect()
 def test_read_error_closes_descriptors(self):
  before=len(list(pathlib.Path('/proc/self/fd').iterdir()))
  with patch.object(c.os,'read',side_effect=OSError('independent failure')):
   with self.assertRaises(OSError):c.inspect()
  self.assertEqual(len(list(pathlib.Path('/proc/self/fd').iterdir())),before)
 def test_mutation_between_read_passes_rejected(self):
  namespace=c.namespace;calls=[]
  def mutate(*args):
   result=namespace(*args)
   if not calls:(self.root/'000.bin').write_bytes(b'changed');calls.append(True)
   return result
  with patch.object(c,'namespace',side_effect=mutate):
   with self.assertRaisesRegex(RuntimeError,'component_recheck_hash'):c.inspect()
class Policy(unittest.TestCase):
 def test_real_root_policy_blocks_atlas(self):
  with patch.object(c,'inspect',side_effect=AssertionError('root check required')):
   with self.assertRaisesRegex(RuntimeError,'root_read_only'):c.main()
 def test_real_trusted_walk_rejects_tmp(self):
  with self.assertRaisesRegex(RuntimeError,'untrusted_parent'):c.walk(pathlib.Path('/tmp'),trusted=True)
if __name__=='__main__':unittest.main(verbosity=2)
