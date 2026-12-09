"""Disposable atlas-owned fixtures; mapped owner policy is not actual root testing."""
import sys,os,json,pathlib,tempfile,unittest,importlib.util,hashlib,time,types
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('stage_r3',P/'stage_r3.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
class Staging(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name);self.root.chmod(0o700);self.source=self.root/'source';self.source.mkdir(mode=0o700);self.parent=self.root/'private';self.parent.mkdir(mode=0o700);(self.source/'nested').mkdir(mode=0o700)
  self.content={'a.py':b'raise RuntimeError("must never execute")\n','nested/b.json':b'{"synthetic":true}\n'}
  for name,value in self.content.items():p=self.source/name;p.write_bytes(value);p.chmod(0o600)
  self.manifest=''.join(hashlib.sha256(raw).hexdigest()+'  '+name+'\n' for name,raw in sorted(self.content.items()));(self.source/'SHA256SUMS').write_text(self.manifest);(self.source/'SHA256SUMS').chmod(0o600)
  values={'SOURCE':self.source,'PARENT':self.parent,'NAME':'fixed-stage','PIN':hashlib.sha256(self.manifest.encode()).hexdigest(),'EXPECTED_COUNT':2,'ROOT_UID':os.geteuid(),'ROOT_GID':os.getegid(),'SOURCE_ROOT_MODE':0o700,'SOURCE_UID':os.geteuid(),'SOURCE_GID':os.getegid(),'START':time.monotonic(),'READ_BYTES':0,'VISITS':0,'PHASE':'PRECHECK','PRESERVE':{}}
  self.enterContext(patch.multiple(s,**values));self.enterContext(patch.object(s.os,'fstatvfs',return_value=types.SimpleNamespace(f_frsize=4096,f_blocks=10000000,f_bavail=9000000)));original=s.walk
  # Production trusted-chain validation remains fixed root0. This mapped fixture
  # substitutes only acquisition of its own private test parent.
  self.enterContext(patch.object(s,'walk',side_effect=lambda path,trusted=False:original(path,False) if path==self.parent else original(path,trusted)))
 def pending(self):return self.parent/'.fixed-stage.pending'
 def assert_empty(self):self.assertEqual(list(self.parent.iterdir()),[])
 def test_exact_copy_and_modes_without_code_execution(self):
  result=s.stage();self.assertTrue(result['root_staging_authenticated']);self.assertFalse(result['candidate_executed']);self.assertFalse(self.pending().exists())
  for name,value in self.content.items():self.assertEqual((self.parent/'fixed-stage'/name).read_bytes(),value)
  for p in (self.parent/'fixed-stage').rglob('*'):self.assertEqual(p.stat().st_mode&0o777,0o700 if p.is_dir() else 0o600)
 def test_existing_final_unchanged(self):
  p=self.parent/'fixed-stage';p.mkdir();(p/'keep').write_text('unchanged')
  with self.assertRaises(RuntimeError):s.stage()
  self.assertEqual((p/'keep').read_text(),'unchanged');self.assertFalse(self.pending().exists())
 def test_existing_pending_rejected(self):
  self.pending().mkdir()
  with self.assertRaises(RuntimeError):s.stage()
  self.assertFalse((self.parent/'fixed-stage').exists())
 def test_final_symlink_never_followed(self):
  victim=self.root/'victim';victim.mkdir();(self.parent/'fixed-stage').symlink_to(victim)
  with self.assertRaises(RuntimeError):s.stage()
  self.assertEqual(list(victim.iterdir()),[])
 def test_wrong_source_hash_before_creation(self):
  (self.source/'a.py').write_text('changed')
  with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_wrong_manifest_before_creation(self):
  with patch.object(s,'PIN','0'*64):
   with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_extra_source_entry_rejected(self):
  p=self.source/'unexpected';p.write_text('x');p.chmod(0o600)
  with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_symlink_source_rejected(self):
  (self.source/'a.py').unlink();(self.source/'a.py').symlink_to(self.source/'nested/b.json')
  with self.assertRaises(OSError):s.stage()
  self.assert_empty()
 def test_source_hardlink_rejected(self):
  os.link(self.source/'a.py',self.root/'other')
  with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_wrong_source_mode_rejected(self):
  (self.source/'a.py').chmod(0o644)
  with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_fifo_source_rejected_without_blocking(self):
  (self.source/'a.py').unlink();os.mkfifo(self.source/'a.py',0o600)
  with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_traversal_path_rejected(self):
  with self.assertRaises(RuntimeError):s.parts('../outside')
  with self.assertRaises(RuntimeError):s.parts('/outside')
 def test_total_content_limit(self):
  with patch.object(s,'MAX_BYTES',1):
   with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_cumulative_read_limit(self):
  with patch.object(s,'MAX_READ',1):
   with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_cumulative_visit_limit(self):
  with patch.object(s,'MAX_VISITS',1):
   with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_expired_duration_rejected(self):
  with patch.object(s,'START',time.monotonic()-241):
   with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_zero_write_retains_private_partial(self):
  with patch.object(s.os,'write',return_value=0):
   with self.assertRaises(RuntimeError):s.stage()
  self.assertTrue(self.pending().is_dir());self.assertFalse((self.parent/'fixed-stage').exists())
 def test_fsync_failure_never_publishes(self):
  with patch.object(s.os,'fsync',side_effect=OSError('synthetic fsync')):
   with self.assertRaises(OSError):s.stage()
  self.assertTrue(self.pending().is_dir());self.assertFalse((self.parent/'fixed-stage').exists())
 def test_rename_failure_retains_private_partial(self):
  with patch.object(s,'no_replace',side_effect=FileExistsError('occupied')):
   with self.assertRaises(FileExistsError):s.stage()
  self.assertTrue(self.pending().is_dir());self.assertFalse((self.parent/'fixed-stage').exists())
 def test_actual_no_replace_keeps_both_entries(self):
  a=self.parent/'a';b=self.parent/'b';a.mkdir();b.mkdir();fd=os.open(self.parent,s.D)
  try:
   with self.assertRaises(FileExistsError):s.no_replace(fd,'a','b')
  finally:os.close(fd)
  self.assertTrue(a.is_dir() and b.is_dir())
 def test_parent_symlink_rejected_by_real_walk(self):
  p=self.root/'alias';p.symlink_to(self.parent)
  with self.assertRaises(OSError):s.walk(p)
 def test_modified_protected_artifact_rejects_before_publish(self):
  with patch.object(s,'preserved',side_effect=[{'a':'good'},{'a':'changed'}]):
   with self.assertRaises(RuntimeError):s.stage()
  self.assertTrue(self.pending().is_dir());self.assertFalse((self.parent/'fixed-stage').exists())
 def test_post_publish_fsync_uncertain_rejected(self):
  original=s.os.fsync
  def sync(fd):
   if (self.parent/'fixed-stage').exists():raise OSError('uncertain after rename')
   return original(fd)
  with patch.object(s.os,'fsync',side_effect=sync):
   with self.assertRaises(OSError):s.stage()
  self.assertTrue((self.parent/'fixed-stage').is_dir())
  with self.assertRaises(RuntimeError):s.stage()
 def test_cli_cannot_override_roots(self):
  with patch.object(s.sys,'argv',['stage.py','--root','/tmp/evil']):
   with self.assertRaisesRegex(RuntimeError,'no_arguments_supported'):s.main()
 def test_untrusted_execution_environment_rejected(self):
  with patch.object(s.sys,'argv',['stage.py']),patch.dict(s.os.environ,{'PYTHONPATH':'/tmp/untrusted'}):
   with self.assertRaisesRegex(RuntimeError,'untrusted_execution_environment'):s.main()
 def test_mount_identity_mismatch_rejected(self):
  def mount(fd):return 'file' if os.path.isfile('/proc/self/fd/'+str(fd)) else 'directory'
  with patch.object(s,'mount',side_effect=mount):
   with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_missing_source_file_before_creation(self):
  (self.source/'a.py').unlink()
  with self.assertRaises(FileNotFoundError):s.stage()
  self.assert_empty()
 def test_cumulative_budget_cannot_reset_between_reads(self):
  s.collect();used=s.READ_BYTES
  with patch.object(s,'MAX_READ',used):
   with self.assertRaises(RuntimeError):s.collect()
  self.assertGreater(s.READ_BYTES,used);self.assert_empty()
 def test_post_publish_content_mutation_rejected(self):
  original=s.no_replace
  def rename(*args):
   original(*args);(self.parent/'fixed-stage/a.py').write_text('changed after rename')
  with patch.object(s,'no_replace',side_effect=rename):
   with self.assertRaisesRegex(RuntimeError,'published_content_hash'):s.stage()
  self.assertTrue((self.parent/'fixed-stage').exists())
 def test_created_directory_replacement_rejected(self):
  original=s.os.open;swapped=[]
  def opening(path,flags,*args,**kwargs):
   if path=='.fixed-stage.pending' and not swapped:
    self.pending().rename(self.parent/'retained');self.pending().mkdir(mode=0o700);swapped.append(True)
   return original(path,flags,*args,**kwargs)
  with patch.object(s.os,'open',side_effect=opening):
   with self.assertRaisesRegex(RuntimeError,'created_directory_replaced'):s.stage()
  self.assertFalse((self.parent/'fixed-stage').exists());self.assertTrue((self.parent/'retained').exists())
 def test_new_stage_never_expands_allowed_scope(self):
  result=s.stage();self.assertEqual(result['path'],str(self.parent/'fixed-stage'));self.assertEqual(set(self.parent.iterdir()),{self.parent/'fixed-stage'});self.assertEqual(result['candidate_manifest'],s.PIN)
 def test_measured_untrusted_source_root_mode(self):
  self.source.chmod(0o775)
  with patch.object(s,'SOURCE_ROOT_MODE',0o775):
   result=s.stage();self.assertTrue(result['root_staging_authenticated'])
  self.assertEqual((self.parent/'fixed-stage').stat().st_mode&0o777,0o700)
 def test_unexpected_source_root_mode_rejected(self):
  self.source.chmod(0o777)
  with self.assertRaises(RuntimeError):s.stage()
  self.assert_empty()
 def test_insufficient_capacity_before_creation(self):
  with patch.object(s.os,'fstatvfs',return_value=types.SimpleNamespace(f_frsize=4096,f_blocks=10000000,f_bavail=1)):
   with self.assertRaisesRegex(RuntimeError,'staging_capacity_reserve'):s.stage()
  self.assert_empty()
 def test_capacity_uses_available_not_root_reserved_blocks(self):
  fd=os.open(self.parent,s.D)
  try:
   value=s.capacity(fd,{'file':b'x'});self.assertEqual(value['reserve_bytes'],4096000000);self.assertEqual(value['maximum_estimated_staging_allocation'],4096+8*1024*1024)
  finally:os.close(fd)
if __name__=='__main__':unittest.main(verbosity=2)
