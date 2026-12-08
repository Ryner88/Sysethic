"""Only disposable data; test secret is synthetic and never dereferenced by reader."""
import sys,pathlib,os,tempfile,unittest,hashlib
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import privileged_adoption as a
import workflow_common as w
import safe_validation as s
class Descriptors(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name);self.data=self.root/'data';self.data.mkdir(mode=0o700);self.file=self.data/'artifact';self.file.write_bytes(b'trusted fixture');self.file.chmod(0o600);self.enterContext(patch.object(w,'WORKER_UID',os.geteuid()));self.enterContext(patch.object(w,'WORKER_GID',os.getegid()))
 def test_exact_descriptor_hash(self):self.assertEqual(a.hashlib_file(self.file),hashlib.sha256(b'trusted fixture').hexdigest())
 def test_symlink_leaf_rejected(self):
  alias=self.data/'alias';alias.symlink_to(self.file.name)
  with self.assertRaises(OSError):a.hashlib_file(alias)
 def test_symlink_parent_rejected(self):
  alias=self.root/'alias';alias.symlink_to('data')
  with self.assertRaises(OSError):a.hashlib_file(alias/'artifact')
 def test_hardlink_rejected(self):
  os.link(self.file,self.data/'other')
  with self.assertRaises(w.Stop):a.hashlib_file(self.file)
 def test_file_metadata_rejected(self):
  self.file.chmod(0o644)
  with self.assertRaises(w.Stop):a.hashlib_file(self.file)
 def test_semantic_reader_nofollow(self):
  alias=self.data/'alias';alias.symlink_to(self.file.name)
  with self.assertRaises(OSError):s.read_data(alias)
 def test_workflow_reader_nofollow(self):
  alias=self.data/'alias';alias.symlink_to(self.file.name)
  with self.assertRaises(OSError):w.read_json(alias)
 def test_parent_replacement_during_hash_rejected(self):
  original=a.hashlib_file;open_dir=a.directories.open_directory;calls=[]
  def changed(path):
   fd=open_dir(path);calls.append(path)
   if len(calls)==1:
    self.data.rename(self.root/'retained');self.data.mkdir(mode=0o700);(self.data/'artifact').write_bytes(b'substitution');(self.data/'artifact').chmod(0o600)
   return fd
  with patch.object(a.directories,'open_directory',side_effect=changed):
   with self.assertRaises(w.Stop):original(self.file)
if __name__=='__main__':unittest.main(verbosity=2)
