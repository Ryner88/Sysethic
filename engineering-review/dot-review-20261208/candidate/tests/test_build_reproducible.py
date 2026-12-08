"""Deterministic generated code tests in disposable copies; no workflow entry."""
import pathlib,sys,tempfile,shutil,subprocess,hashlib,unittest,ast,re
P=pathlib.Path(__file__).resolve().parents[1]
class Reproducible(unittest.TestCase):
 def test_two_consecutive_builds_have_identical_hashes(self):
  with tempfile.TemporaryDirectory(prefix='sysethic-reproducible-build-') as directory:
   root=pathlib.Path(directory);shutil.copytree(P/'components',root/'components')
   for name in ('worker_entry.in','operator_entry.py','verify_entry.py','build_credentials.py'):shutil.copyfile(P/name,root/name)
   def build():
    r=subprocess.run(['/usr/bin/python3.12','-I','-S','-B',str(root/'build_credentials.py')],env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C'},capture_output=True,timeout=20);self.assertEqual(r.returncode,0,r.stderr.decode());return {str(f.relative_to(root)):hashlib.sha256(f.read_bytes()).hexdigest() for f in root.rglob('*') if f.is_file()}
   self.assertEqual(build(),build())
 def test_hash_literals_are_not_diagnostic_codes(self):
  with tempfile.TemporaryDirectory(prefix='sysethic-code-whitelist-') as directory:
   root=pathlib.Path(directory);shutil.copytree(P/'components',root/'components')
   for name in ('worker_entry.in','operator_entry.py','verify_entry.py','build_credentials.py'):shutil.copyfile(P/name,root/name)
   r=subprocess.run(['/usr/bin/python3.12','-I','-S','-B',str(root/'build_credentials.py')],capture_output=True,timeout=20);self.assertEqual(r.returncode,0,r.stderr.decode());tree=ast.parse((root/'worker_entry.py').read_text());node=next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='SAFE_CODES' for t in n.targets));codes=ast.literal_eval(node);self.assertTrue(codes);self.assertFalse(any(re.fullmatch('[a-f0-9]{64}',x) for x in codes))
if __name__=='__main__':unittest.main(verbosity=2)
