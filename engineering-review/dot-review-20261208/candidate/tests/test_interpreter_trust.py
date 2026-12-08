"""Synthetic interpreter trust tests; never reads production databases or credentials."""
import ast,hashlib,importlib.util,json,os,sqlite3,stat,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'components'),str(ROOT/'tests')]
import privileged_dispatcher as d
import workflow_common as w
import test_workflow as fixtures
class InterpreterTrustTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(prefix='sysethic-interpreter-synthetic-');self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
  self.recovery=self.root/'recovery';self.offhost=self.root/'offhost';self.recovery.write_bytes(b'SYNTHETIC_RECOVERY');self.offhost.write_bytes(b'SYNTHETIC_OFFHOST');self.recovery.chmod(0o644);self.offhost.chmod(0o644)
 def check(self,wrong_owner=False,wrong_mode=False,bad_parent=False,symlink=False):
  original_stat=Path.stat;original_symlink=Path.is_symlink
  def stat_model(p,*args,**kw):
   s=original_stat(p,*args,**kw)
   if p in {self.recovery,self.offhost} or (p==Path('/usr/bin/python3.12') and (wrong_owner or wrong_mode)) or (p==Path('/usr/bin') and bad_parent):
    values=list(s)
    if p in {self.recovery,self.offhost}:values[4]=values[5]=0
    if p==Path('/usr/bin/python3.12') and wrong_owner:values[4]=996
    if p==Path('/usr/bin/python3.12') and wrong_mode:values[0]|=0o020
    if p==Path('/usr/bin') and bad_parent:values[4]=996
    return os.stat_result(values)
   return s
  with patch.object(d,'RECOVERY',str(self.recovery)),patch.object(d,'OFFHOST',str(self.offhost)),patch.dict(w.CONTRACT,{'RECOVERY_SHA':hashlib.sha256(b'SYNTHETIC_RECOVERY').hexdigest(),'OFFHOST_SHA':hashlib.sha256(b'SYNTHETIC_OFFHOST').hexdigest()}),patch.object(d.inventory,'production_inventory',return_value={'packages_sha256':'SYNTHETIC','metadata_sha256':'SYNTHETIC'}),patch.object(Path,'stat',stat_model),patch.object(Path,'is_symlink',lambda p:True if symlink and p==Path('/usr/bin/python3.12') else original_symlink(p)):
   return d._helper_pins()
 def test_verified_system_interpreter(self):self.assertEqual(self.check()['sha256'],'6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410')
 def test_application_interpreter_still_rejected(self):
  with patch.object(d,'PYTHON','/opt/saaoe/venv/bin/python'):
   with self.assertRaisesRegex(w.Stop,'qualification_python_path_changed'):self.check()
 def test_original_predicate_rejects_copied_service_interpreter(self):
  tree=ast.parse((ROOT/'original/integration-v3-privileged_dispatcher.py').read_text());fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='_helper_pins');condition=next(n for n in ast.walk(fn) if isinstance(n,ast.Call) and len(n.args)==2 and isinstance(n.args[1],ast.Constant) and n.args[1].value=='approved_python_target').args[0]
  real=self.root/'python';real.write_bytes(b'SYNTHETIC');real.chmod(0o755);info=real.stat()
  self.assertFalse(eval(compile(ast.Expression(condition),'<original-predicate>','eval'),{'Path':Path,'stat':stat,'__import__':__import__,'real':real,'info':info}))
 def test_hash_substitution(self):
  with patch.object(d,'PYTHON_SHA256','0'*64):
   with self.assertRaisesRegex(w.Stop,'qualification_python_hash_or_path_changed'):self.check()
 def test_other_root_owned_python_path_rejected(self):
  with patch.object(d,'PYTHON','/usr/bin/python3'):
   with self.assertRaisesRegex(w.Stop,'qualification_python_path_changed'):self.check()
 def test_wrong_owner(self):
  with self.assertRaisesRegex(w.Stop,'approved_python_target'):self.check(wrong_owner=True)
 def test_wrong_permissions(self):
  with self.assertRaisesRegex(w.Stop,'approved_python_target'):self.check(wrong_mode=True)
 def test_untrusted_parent(self):
  with self.assertRaisesRegex(w.Stop,'qualification_python_parent_untrusted'):self.check(bad_parent=True)
 def test_symlink_rejected(self):
  with self.assertRaisesRegex(w.Stop,'absolute_nonsymlink_path_required'):self.check(symlink=True)
 def test_parent_acl_fails_closed(self):
  with patch.object(os,'listxattr',return_value=['system.posix_acl_access']):
   with self.assertRaisesRegex(w.Stop,'qualification_python_parent_acl_requires_review'):self.check()
 def test_stdlib_and_native_modules(self):
  code='import sqlite3,_sqlite3,ssl,_ssl,zlib,tarfile,hashlib,_hashlib,ctypes,json,importlib.metadata; print(sqlite3.sqlite_version)'
  p=subprocess.run([d.PYTHON,'-I','-S','-B','-c',code],capture_output=True,text=True,cwd='/',env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent'},check=True);self.assertTrue(p.stdout.strip())
 def test_poisoned_pythonpath_and_cwd_cannot_substitute(self):
  marker=self.root/'POISONED';(self.root/'sitecustomize.py').write_text('raise RuntimeError("POISON")');(self.root/'json.py').write_text('raise RuntimeError("POISON")')
  env={'PATH':'/usr/bin:/bin','HOME':str(self.root),'PYTHONPATH':str(self.root),'PYTHONUSERBASE':str(self.root)}
  p=subprocess.run([d.PYTHON,'-I','-S','-B','-c','import json,sys;print(json.dumps({"isolated":sys.flags.isolated,"json":json.__file__}))'],cwd=self.root,env=env,capture_output=True,text=True,check=True);row=json.loads(p.stdout);self.assertEqual(row['isolated'],1);self.assertFalse(row['json'].startswith(str(self.root)));self.assertFalse(marker.exists())
 def test_fixed_command_environment_and_cwd(self):
  observed={};real=subprocess.Popen
  def capture(args,**kw):observed.update(kw);return real(args,**kw)
  with patch.object(d.subprocess,'Popen',side_effect=capture),patch.dict(os.environ,{'PYTHONPATH':'SYNTHETIC_POISON','SAAOE_B2_APPLICATION_KEY':'SYNTHETIC_NOT_A_CREDENTIAL'}):
   result=d._run([d.PYTHON,'-I','-S','-B','-c','print("ok")'],10)
  self.assertEqual(result,'ok');self.assertEqual(observed['cwd'],'/');self.assertNotIn('PYTHONPATH',observed['env']);self.assertNotIn('SAAOE_B2_APPLICATION_KEY',observed['env']);self.assertEqual(observed['env']['PYTHONNOUSERSITE'],'1')
 def test_capture_verify_invocations_isolated(self):
  source=(ROOT/'components/privileged_dispatcher.py').read_text();self.assertEqual(source.count("PYTHON,'-I','-S','-B',RECOVERY"),1);self.assertIn("PYTHON,'-I','-S','-B','-c',_capture_program()",source);self.assertIn('WorkingDirectory=/',d.unit_policy());self.assertIn('PrivateNetwork=yes',d.unit_policy())
 def test_freshness_and_authorization_source_unchanged(self):
  old=ast.parse((ROOT/'original/integration-v3-privileged_dispatcher.py').read_text());new=ast.parse((ROOT/'components/privileged_dispatcher.py').read_text())
  for name in ['authorization','dispatch']:
   a=next(n for n in old.body if isinstance(n,ast.FunctionDef) and n.name==name);b=next(n for n in new.body if isinstance(n,ast.FunctionDef) and n.name==name);self.assertEqual(ast.dump(a),ast.dump(b))
  self.assertEqual(hashlib.sha256((ROOT/'components/v3_contract.json').read_bytes()).hexdigest(),'6752d76ee9dd3a03cee63effa9f043342c3465d27bcd86f0f929e202cae7df3b')
if __name__=='__main__':unittest.main(verbosity=2)
