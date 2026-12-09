import pathlib,sys,os,unittest,tempfile,time,types,hashlib,importlib.util
from unittest.mock import patch
R=pathlib.Path(__file__).resolve().parent;spec=importlib.util.spec_from_file_location('reviewed_stager',R/'copy/stage_r3.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
class Independent(unittest.TestCase):
 def test_actual_source_collect_only(self):
  data=s.collect();self.assertEqual(len(data),416);self.assertEqual(hashlib.sha256(data['SHA256SUMS']).hexdigest(),s.PIN);self.assertEqual(sum(map(len,data.values())),5751734)
 def test_unmapped_root_requirement_rejects_atlas_before_walk(self):
  with patch.object(s,'walk',side_effect=AssertionError('must reject before opening root path')):
   with self.assertRaisesRegex(RuntimeError,'root_required'):s.stage()
 def test_real_trusted_chain_rejects_tmp_write_permissions(self):
  with self.assertRaisesRegex(RuntimeError,'untrusted_parent_chain'):s.walk(pathlib.Path('/tmp'),trusted=True)
class OwnFixture(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(dir=R);self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name);self.parent=self.root/'dest';self.parent.mkdir(mode=0o700);self.src=self.root/'source';self.src.mkdir(mode=0o775);self.src.chmod(0o775);self.content=b'This is data, never executed.\n';(self.src/'fixture.bin').write_bytes(self.content);(self.src/'fixture.bin').chmod(0o600);raw=(hashlib.sha256(self.content).hexdigest()+'  fixture.bin\n').encode();(self.src/'SHA256SUMS').write_bytes(raw);(self.src/'SHA256SUMS').chmod(0o600);self.anchor=self.root/'protected';self.anchor.write_bytes(b'protected fixture');self.anchor.chmod(0o600)
  original=s.walk
  self.enterContext(patch.multiple(s,SOURCE=self.src,PARENT=self.parent,NAME='exclusive-review',PIN=hashlib.sha256(raw).hexdigest(),EXPECTED_COUNT=1,ROOT_UID=os.geteuid(),ROOT_GID=os.getegid(),SOURCE_UID=os.geteuid(),SOURCE_GID=os.getegid(),START=time.monotonic(),READ_BYTES=0,VISITS=0,PHASE='PRECHECK',PRESERVE={str(self.anchor):hashlib.sha256(b'protected fixture').hexdigest()}))
  self.enterContext(patch.object(s,'walk',side_effect=lambda path,trusted=False:original(path,False) if path in {self.parent,self.root} else original(path,trusted)))
  self.enterContext(patch.object(s.os,'fstatvfs',return_value=types.SimpleNamespace(f_frsize=4096,f_blocks=1000000,f_bavail=900000)))
 def fds(self):return len(list(pathlib.Path('/proc/self/fd').iterdir()))
 def test_actual_preserve_read_and_complete_copy(self):
  self.assertTrue(s.stage()['protected_artifacts_unchanged']);self.assertEqual((self.parent/'exclusive-review/fixture.bin').read_bytes(),self.content)
 def test_bad_preservation_pin_prevents_any_destination(self):
  self.anchor.write_bytes(b'changed');before=self.fds()
  with self.assertRaisesRegex(RuntimeError,'protected_file_hash'):s.stage()
  self.assertEqual(list(self.parent.iterdir()),[]);self.assertEqual(self.fds(),before)
 def test_fsync_failure_retains_pending_without_fd_leak(self):
  before=self.fds()
  with patch.object(s.os,'fsync',side_effect=OSError('independent injected sync unavailable')):
   with self.assertRaises(OSError):s.stage()
  self.assertEqual(self.fds(),before);self.assertEqual({p.name for p in self.parent.iterdir()},{'.exclusive-review.pending'})
 def test_partial_write_loop_completes(self):
  write=os.write
  with patch.object(s.os,'write',side_effect=lambda fd,raw:write(fd,raw[:1])):self.assertTrue(s.stage()['root_staging_authenticated'])
  self.assertEqual((self.parent/'exclusive-review/fixture.bin').read_bytes(),self.content)
 def test_post_publication_preservation_change_is_hold(self):
  rename=s.no_replace
  def mutate(*args):rename(*args);self.anchor.write_bytes(b'changed')
  before=self.fds()
  with patch.object(s,'no_replace',side_effect=mutate):
   with self.assertRaisesRegex(RuntimeError,'protected_file_hash'):s.stage()
  self.assertEqual(self.fds(),before);self.assertTrue((self.parent/'exclusive-review').exists())
  with self.assertRaisesRegex(RuntimeError,'existing_staging_stop_no_overwrite'):s.stage()
if __name__=='__main__':unittest.main(verbosity=2)
