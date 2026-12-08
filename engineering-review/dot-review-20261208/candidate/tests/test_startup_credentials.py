"""Credential file read tests on disposable data; readonly mount modeled explicitly."""
import pathlib,sys,tempfile,os,unittest,types,hashlib
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import startup_credentials as s
class Credentials(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=pathlib.Path(self.tmp.name);self.fd=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY);self.addCleanup(os.close,self.fd);self.model=self.enterContext(patch.object(s.os,'fstatvfs',return_value=types.SimpleNamespace(f_flag=os.ST_RDONLY)))
 def put(self,name,raw=b'fixture'):
  p=self.path/name;p.write_bytes(raw);p.chmod(0o400);return p
 def test_read_exact_readonly_regular(self):self.put('data');self.assertEqual(s.read(self.fd,'data',100),b'fixture')
 def test_writable_file_rejected(self):
  p=self.put('data');p.chmod(0o600)
  with self.assertRaises(s.Reject):s.read(self.fd,'data',100)
 def test_writable_mount_rejected(self):
  self.put('data');self.model.return_value.f_flag=0
  with self.assertRaises(s.Reject):s.read(self.fd,'data',100)
 def test_symlink_rejected(self):
  self.put('data');(self.path/'alias').symlink_to('data')
  with self.assertRaises(OSError):s.read(self.fd,'alias',100)
 def test_hardlink_rejected(self):
  self.put('data');os.link(self.path/'data',self.path/'alias')
  with self.assertRaises(s.Reject):s.read(self.fd,'data',100)
 def test_size_limit_rejected(self):
  self.put('data',b'x'*101)
  with self.assertRaises(s.Reject):s.read(self.fd,'data',100)
 def test_path_traversal_rejected(self):
  with self.assertRaises(s.Reject):s.read(self.fd,'../data',100)
 def test_code_hash_mismatch_rejected(self):
  self.put('module.py',b'PASS=True\n');self.put('launch.json',b'{}');self.put('entry.py',b'')
  with patch.object(s,'open_directory',side_effect=lambda unit:os.dup(self.fd)):
   with self.assertRaisesRegex(s.Reject,'code_hash'):s.authenticate({'module.py':'0'*64})
 def test_unexpected_credential_rejected(self):
  self.put('module.py');self.put('launch.json');self.put('entry.py');self.put('unexpected')
  with patch.object(s,'open_directory',side_effect=lambda unit:os.dup(self.fd)):
   with self.assertRaisesRegex(s.Reject,'inventory'):s.authenticate({'module.py':hashlib.sha256(b'fixture').hexdigest()})
 def test_verified_module_executes_without_path_insertion(self):
  sources={'sysethic_synthetic_module.py':b'VALUE=42\n'};previous=list(sys.path);finder=s.install(sources)
  try:
   import sysethic_synthetic_module
   self.assertEqual(sysethic_synthetic_module.VALUE,42);self.assertEqual(sys.path,previous)
  finally:sys.meta_path.remove(finder);sys.modules.pop('sysethic_synthetic_module',None)
 def test_preloaded_module_rejected(self):
  with self.assertRaises(s.Reject):s.install({'sys.py':b'VALUE=1\n'})
 def test_pin_map_path_rejected(self):
  with self.assertRaises(s.Reject):s.authenticate({'../code.py':'0'*64})
if __name__=='__main__':unittest.main(verbosity=2)
