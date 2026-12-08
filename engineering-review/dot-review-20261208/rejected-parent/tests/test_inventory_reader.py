"""Untrusted metadata fixtures; no production paths, credentials or network."""
import copy,hashlib,importlib.util,json,os,shutil,sqlite3,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'components'))
import inventory_reader as reader
import capture_adapter as adapter
import privileged_dispatcher as dispatcher
class InventoryTests(unittest.TestCase):
 def setUp(self):
  original_umask=os.umask(0o077);self.addCleanup(os.umask,original_umask)
  self.temp=tempfile.TemporaryDirectory(prefix='sysethic-inventory-synthetic-');self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name);self.site=self.root/'site';self.site.mkdir(mode=0o700);self.uid=os.geteuid();self.gid=os.getegid();self.add('Flask','3.1.0');self.add('Alpha_Pkg','1.0+local')
 def add(self,name,version,folder=None):
  path=self.site/(folder or (name+'-'+version+'.dist-info'));path.mkdir(mode=0o700);p=path/'METADATA';p.write_text('Metadata-Version: 2.1\nName: '+name+'\nVersion: '+version+'\n\nDescription\n');p.chmod(0o600);return p
 def read(self,**kw):return reader.read_inventory(str(self.site),uid=self.uid,gid=self.gid,python_version='3.12.3',**kw)
 def reject(self,action,regex=None):
  action()
  with self.assertRaises((reader.InventoryError,OSError)) as error:self.read()
  if regex:self.assertRegex(str(error.exception),regex)
 def test_exact_raw_names_versions_and_sorted_order(self):self.assertEqual(self.read()['versions'],{'python':'3.12.3','packages':[['Alpha_Pkg','1.0+local'],['Flask','3.1.0']]})
 def test_no_system_fallback(self):self.assertEqual(self.read()['distribution_count'],2);self.assertNotIn('Twisted',str(self.read()['versions']))
 def test_expected_inventory_hash_exact(self):
  good=self.read();self.assertEqual(self.read(expected_packages_sha256=good['packages_sha256']),good)
  with self.assertRaisesRegex(reader.InventoryError,'approved_application_inventory_mismatch'):self.read(expected_packages_sha256='0'*64)
 def test_duplicate_same_name_rejected(self):self.reject(lambda:self.add('Flask','3.1.0',folder='duplicate.dist-info'),'duplicate_distribution')
 def test_duplicate_normalized_name_rejected(self):self.reject(lambda:self.add('alpha-pkg','2.0'),'duplicate_distribution')
 def test_conflicting_version_rejected(self):self.reject(lambda:self.add('Flask','99'),'duplicate_distribution')
 def file(self):return self.site/'Flask-3.1.0.dist-info/METADATA'
 def test_missing_version(self):self.reject(lambda:self.file().write_text('Name: Flask\n\n'),'missing_or_duplicate')
 def test_missing_name(self):self.reject(lambda:self.file().write_text('Version: 1.0\n\n'),'missing_or_duplicate')
 def test_invalid_version(self):self.reject(lambda:self.file().write_text('Name: Flask\nVersion: !!! bad\n\n'),'version_invalid')
 def test_duplicate_header(self):self.reject(lambda:self.file().write_text('Name: Flask\nName: Evil\nVersion: 1.0\n\n'),'missing_or_duplicate')
 def test_nul_and_invalid_utf8(self):
  for raw in [b'Name: Flask\x00\nVersion: 1\n',b'Name: Flask\nVersion: \xff\n']:
   self.file().write_bytes(raw)
   with self.assertRaises(reader.InventoryError):self.read()
 def test_malformed_header(self):self.reject(lambda:self.file().write_text('bad header\nName: Flask\nVersion: 1.0\n'),'parse_defect')
 def test_symlink_metadata_file(self):
  p=self.file();victim=self.root/'outside';p.rename(victim);p.symlink_to(victim)
  with self.assertRaises(OSError):self.read()
 def test_symlink_distribution_directory(self):
  d=self.file().parent;other=self.root/'outside';d.rename(other);d.symlink_to(other,target_is_directory=True)
  with self.assertRaises(reader.InventoryError):self.read()
 def test_symlink_site_root(self):
  new=self.root/'new';self.site.rename(new);self.site.symlink_to(new,target_is_directory=True)
  with self.assertRaises(OSError):self.read()
 def test_lexical_traversal(self):
  with self.assertRaisesRegex(reader.InventoryError,'canonical_path_required'):reader.read_inventory(str(self.site/'..'/'site'),uid=self.uid,gid=self.gid,python_version='3.12.3')
 def test_pth_import_payload_never_executes(self):
  marker=self.root/'EXECUTED';p=self.site/'evil.pth';p.write_text('import pathlib;pathlib.Path('+repr(str(marker))+').write_text("bad")\n');p.chmod(0o600)
  with self.assertRaisesRegex(reader.InventoryError,'pth_executable_line_requires_review'):self.read()
  self.assertFalse(marker.exists())
 def test_pth_external_path_requires_review(self):self.reject(lambda:(self.site/'extend.pth').write_text('/tmp/unapproved\n'),'pth_path_extension_requires_review')
 def test_pth_symlink(self):
  p=self.root/'p';p.write_text('# safe\n');(self.site/'p.pth').symlink_to(p)
  with self.assertRaises(OSError):self.read()
 def test_entry_points_setup_and_customization_not_executed(self):
  marker=self.root/'EXECUTED';prior_customization=sys.modules.get('sitecustomize')
  for p in [self.file().parent/'entry_points.txt',self.site/'sitecustomize.py',self.site/'usercustomize.py',self.site/'setup.py']:
   p.write_text('raise RuntimeError("MUST_NOT_EXECUTE")\n')
  self.read();self.assertFalse(marker.exists());self.assertIs(sys.modules.get('sitecustomize'),prior_customization);self.assertFalse(str(getattr(sys.modules.get('sitecustomize'),'__file__','')).startswith(str(self.site)))
 def test_environment_injection_ignored(self):
  before=self.read()
  with patch.dict(os.environ,{'PYTHONPATH':str(self.site),'PYTHONHOME':'BAD','SAAOE_DATABASE_PATH':'BAD'}):self.assertEqual(before,self.read())
 def test_metadata_modified_during_read(self):
  done=[]
  def hook(event,name):
   if event=='metadata_read' and name.startswith('Flask') and not done:self.file().write_text('Name: Flask\nVersion: 9.0\n\n');done.append(True)
  with self.assertRaises(reader.InventoryError):self.read(hook=hook)
 def test_metadata_modified_between_records(self):
  def hook(event,name):
   if event=='scan_complete':self.file().write_text('Name: Flask\nVersion: 9.0\n\n')
  with self.assertRaisesRegex(reader.InventoryError,'metadata_changed_across_inventory'):self.read(hook=hook)
 def test_root_substitution(self):
  def hook(event,name):
   if event=='scan_complete':self.site.rename(self.root/'retained');self.site.mkdir(mode=0o700)
  with self.assertRaises(reader.InventoryError):self.read(hook=hook)
 def test_permission_error_not_suppressed(self):
  original=os.open
  def denied(path,*args,**kwargs):
   if path=='METADATA':raise PermissionError('SYNTHETIC_DENIED')
   return original(path,*args,**kwargs)
  with patch.object(os,'open',side_effect=denied):
   with self.assertRaises(PermissionError):self.read()
 def test_world_writable_metadata(self):self.reject(lambda:self.file().chmod(0o666),'owner_mode')
 def test_wrong_owner(self):
  with self.assertRaises(reader.InventoryError):reader.read_inventory(str(self.site),uid=12345,gid=12345,python_version='3.12.3')
 def test_hardlink_metadata(self):
  os.link(self.file(),self.root/'linked')
  with self.assertRaises(reader.InventoryError):self.read()
 def test_file_size_limit(self):
  with patch.object(reader,'MAX_FILE',16):
   with self.assertRaises(reader.InventoryError):reader.parse_distribution(self.file().read_bytes())
 def test_record_count_limit(self):
  with patch.object(reader,'MAX_RECORDS',1):
   with self.assertRaisesRegex(reader.InventoryError,'distribution_count_exceeded'):self.read()
 def test_total_size_limit(self):
  with patch.object(reader,'MAX_TOTAL',10):
   with self.assertRaisesRegex(reader.InventoryError,'total_size'):self.read()
 def test_entry_count_limit(self):
  with patch.object(reader,'MAX_ENTRIES',1):
   with self.assertRaisesRegex(reader.InventoryError,'entry_count'):self.read()
 def test_header_and_line_bounds(self):
  for raw in [b'Name: X\nVersion: 1\n'+b'X: Y\n'*600+b'\n',b'Name: X\nVersion: 1\nX: '+b'a'*20000+b'\n\n']:
   with self.assertRaises(reader.InventoryError):reader.parse_distribution(raw)
 def test_empty_and_egg_file_rejected(self):
  shutil.rmtree(self.site);self.site.mkdir(mode=0o700)
  with self.assertRaisesRegex(reader.InventoryError,'empty_application_inventory'):self.read()
  (self.site/'test.egg-info').write_text('Name: X\nVersion: 1\n')
  with self.assertRaisesRegex(reader.InventoryError,'distribution_directory_required'):self.read()
 def test_egg_directory_compatible(self):
  p=self.site/'Other.egg-info';p.mkdir(mode=0o700);(p/'PKG-INFO').write_text('Name: Other\nVersion: 2.0\n\n');(p/'PKG-INFO').chmod(0o600);self.assertIn(['Other','2.0'],self.read()['versions']['packages'])
 def test_body_line_count_limit(self):
  raw=b'Name: X\nVersion: 1\n\n'+b'\n'*20000
  with self.assertRaisesRegex(reader.InventoryError,'metadata_line_count'):reader.parse_distribution(raw)
 def test_deterministic_serialization(self):self.assertEqual(json.dumps(self.read(),sort_keys=True),json.dumps(self.read(),sort_keys=True))
 def test_proxy_intercepts_exact_inventory_only(self):
  original=type('NoExec',(),{'check_output':lambda *a,**k:(_ for _ in ()).throw(AssertionError('unexpected execution'))})()
  before=self.read();proxy=adapter.InventoryProbe(original,self.root,before);raw=proxy.check_output([adapter.PYTHON,'-B','-c',adapter.METADATA_CODE]);self.assertEqual(json.loads(raw),before['versions'])
  with self.assertRaises(reader.InventoryError):proxy.check_output([adapter.PYTHON,'-B','-c',adapter.METADATA_CODE])
  with self.assertRaises(reader.InventoryError):adapter.InventoryProbe(original,self.root,before).check_output([adapter.PYTHON,'-c','evil'])
 def test_pinned_helper_synthetic_capture_preserves_versions(self):
  source=ROOT/'tests/fixtures/scripts/saaoe_recovery.py';helper=adapter.load_helper(source,adapter.RECOVERY_SHA,uid=self.uid,gid=self.gid);repo=self.root/'repo';repo.mkdir();(repo/'web').mkdir();(repo/'web/saaoe_api.py').write_text("SAAOE_VERSION='test'\n");(repo/'requirements.txt').write_text('# fixture\n')
  (repo/'web/config.py').write_text('# synthetic config source\n');(repo/'web/saaoe_cli.py').write_text('# synthetic CLI source\n')
  subprocess.run(['/usr/bin/git','init','-q',str(repo)],check=True);subprocess.run(['/usr/bin/git','-C',str(repo),'add','.'],check=True);subprocess.run(['/usr/bin/git','-C',str(repo),'-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','synthetic'],check=True)
  (self.root/'data').mkdir();db=self.root/'data/source.db'
  with sqlite3.connect(db) as conn:
   for name in helper.REQUIRED_TABLES:conn.execute('CREATE TABLE '+name+' (id INTEGER PRIMARY KEY)')
  output=self.root/'capture';output.mkdir(mode=0o700);original_hash=hashlib.sha256(source.read_bytes()).hexdigest();result=adapter.capture(db,repo,output,helper=helper,inventory_snapshot=self.read);bundle=Path(result['bundle_path']);manifest=json.loads((bundle/'manifest.json').read_bytes());self.assertEqual(manifest['versions'],self.read()['versions']);self.assertEqual(helper.verify(bundle)['integrity'],'ok');self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(),original_hash)
 def test_approved_28_record_semantic_contract(self):
  reference=json.loads((ROOT/'original/approved-application-inventory.json').read_bytes())
  shutil.rmtree(self.site);self.site.mkdir(mode=0o700)
  for i,(name,version) in enumerate(reference['versions']['packages']):self.add(name,version,folder='fixture-'+str(i)+'.dist-info')
  actual=self.read(expected_packages_sha256=reference['package_inventory_sha256']);self.assertEqual(actual['versions'],reference['versions']);self.assertEqual(actual['distribution_count'],28)
 def test_no_site_initialization_in_actual_bootstrap(self):
  # Root ownership is represented synthetically; the source/hash checks run unchanged.
  stat_original=Path.lstat
  def owned(p,*args,**kw):
   info=stat_original(p,*args,**kw)
   if p in {ROOT/'components/inventory_reader.py',ROOT/'components/capture_adapter.py',ROOT/'components/safe_git.py'}:
    fields=list(info);fields[4]=fields[5]=0;fields[0]=(fields[0]&~0o777)|0o600;return os.stat_result(fields)
   return info
  with patch.object(Path,'lstat',owned):program=dispatcher._capture_program()
  self.assertLess(len(program.encode()),65536)
  p=subprocess.run(['/usr/bin/python3.12','-I','-S','-B','-c',program,'--help'],capture_output=True,text=True,cwd='/',env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','PYTHONPATH':str(self.site)},check=True)
  self.assertIn('Trusted capture adapter',p.stdout)
  check=subprocess.run(['/usr/bin/python3.12','-I','-S','-B','-c','import sys,json;print(json.dumps({"site": "site" in sys.modules, "custom": "sitecustomize" in sys.modules, "paths": sys.path}))'],capture_output=True,text=True,check=True)
  result=json.loads(check.stdout);self.assertFalse(result['site']);self.assertFalse(result['custom']);self.assertFalse(any('site-packages' in x or 'dist-packages' in x for x in result['paths']))
 def test_adapted_probe_never_executes_python(self):
  original=type('NoExec',(),{'check_output':lambda *a,**k:(_ for _ in ()).throw(AssertionError('no interpreter may execute'))})()
  self.assertEqual(json.loads(adapter.InventoryProbe(original,self.root,self.read()).check_output([adapter.PYTHON,'-B','-c',adapter.METADATA_CODE])),self.read()['versions'])
 def test_inventory_change_stops_before_capture(self):
  helper=type('NeverBackup',(),{'subprocess':subprocess,'backup':lambda *a,**k:(_ for _ in ()).throw(AssertionError('must not capture'))})()
  with self.assertRaises(reader.InventoryError):adapter.capture(None,None,None,helper=helper,inventory_snapshot=lambda:(_ for _ in ()).throw(reader.InventoryError('missing')))
if __name__=='__main__':unittest.main(verbosity=2)
