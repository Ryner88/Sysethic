"""Real metadata reads on disposable fixtures, exact historical name/version set."""
import pathlib,sys,tempfile,json,os,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components')]
import budgeted_inventory as b
import attestation_core as c
from operation_budget import OperationBudget
class Inventory(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(prefix='sysethic-budgeted-inventory-');self.addCleanup(self.temp.cleanup);self.root=pathlib.Path(self.temp.name);self.site=self.root/'site';self.site.mkdir(mode=0o700);self.expected=json.loads((P/'test-fixtures/approved-application-inventory.json').read_bytes())['versions'];self.b=OperationBudget('1'*32)
  for index,(name,version) in enumerate(self.expected['packages']):
   d=self.site/('fixture'+str(index)+'.dist-info');d.mkdir(mode=0o700);p=d/'METADATA';p.write_text('Metadata-Version: 2.1\nName: '+name+'\nVersion: '+version+'\n\n');p.chmod(0o600)
 def read(self,**kwargs):return b.read_inventory(str(self.site),budget=self.b,uid=os.geteuid(),gid=os.getegid(),python_version='3.12.3',**kwargs)
 def test_all_28_exact_names_versions_order(self):
  result=self.read(expected_packages_sha256=b.original.EXPECTED_PACKAGES_SHA256);self.assertEqual(result['versions'],self.expected);self.assertEqual(result['distribution_count'],28);self.assertGreater(self.b.used['metadata'],1000);self.assertEqual(self.b.used['fds'],0)
 def test_scans_share_cumulative_accounting(self):
  self.read();before=dict(self.b.used);self.read();self.assertGreater(self.b.used['metadata'],before['metadata']);self.assertGreater(self.b.used['directories'],before['directories']);self.assertEqual(self.b.used['fds'],0)
 def test_third_inventory_cannot_reset_context(self):
  self.read();self.read()
  with self.assertRaisesRegex(c.Reject,'read_reuse'):self.read()
 def test_cross_component_budget_exhaustion(self):
  self.b.charge('metadata',self.b.limits.metadata-100)
  with self.assertRaises(c.Reject):self.read()
  self.assertTrue(self.b.failed);self.assertEqual(self.b.used['fds'],0)
 def test_fd_budget_exhaustion(self):
  self.b.charge('fds',self.b.limits.fds)
  with self.assertRaises(c.Reject):self.read()
  self.assertEqual(self.b.used['fds'],self.b.limits.fds)
 def test_directory_budget_exhaustion(self):
  self.b.charge('directories',self.b.limits.directories)
  with self.assertRaises(c.Reject):self.read()
 def test_invalid_duplicate_distribution_rejected(self):
  d=self.site/'extra.dist-info';d.mkdir();(d/'METADATA').write_text('Name: Flask\nVersion: 3.1.1\n')
  with self.assertRaises(b.original.InventoryError):self.read()
 def test_pth_code_not_executed(self):
  marker=self.root/'EXECUTED';(self.site/'attack.pth').write_text('import pathlib; pathlib.Path('+repr(str(marker))+').touch()\n')
  with self.assertRaises(b.original.InventoryError):self.read()
  self.assertFalse(marker.exists())
 def test_application_package_not_imported(self):
  (self.site/'flask.py').write_text('raise RuntimeError("must not import")');self.assertEqual(self.read()['versions'],self.expected)
 def test_metadata_symlink_rejected(self):
  p=next(self.site.glob('*.dist-info/METADATA'));p.unlink();p.symlink_to('/etc/passwd')
  with self.assertRaises(OSError):self.read()
 def test_namespace_mutation_rejected(self):
  def changed(event,name):
   if event=='scan_complete':(self.site/'late.dist-info').mkdir(exist_ok=True)
  with self.assertRaises(b.original.InventoryError):self.read(hook=changed)
 def test_original_functions_and_os_unchanged(self):
  function=b.original.read_inventory;module=b.original.os;self.read();self.assertIs(b.original.read_inventory,function);self.assertIs(b.original.os,module);self.assertIs(module,os)
if __name__=='__main__':unittest.main(verbosity=2)
