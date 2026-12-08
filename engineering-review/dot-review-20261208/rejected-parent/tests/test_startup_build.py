"""Generated-source consistency and early broker rejection, no unit execution."""
import unittest,pathlib,hashlib,json,ast,sys
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import broker_host,capture_session
class Build(unittest.TestCase):
 def values(self,name):
  tree=ast.parse((P/name).read_text());return {n.targets[0].id:ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id in {'CODE_PINS','UNIT'}}
 def test_worker_pins_match_every_source(self):
  for name,pin in self.values('worker_entry.py')['CODE_PINS'].items():self.assertEqual(hashlib.sha256((P/'components'/name).read_bytes()).hexdigest(),pin,name)
 def test_broker_pins_match_every_source(self):
  for name,pin in self.values('broker_entry.py')['CODE_PINS'].items():self.assertEqual(hashlib.sha256((P/'components'/name).read_bytes()).hexdigest(),pin,name)
 def test_publisher_source_excluded_from_worker(self):
  self.assertTrue({'broker_host.py','startup_launcher.py','startup_runtime.py'}.isdisjoint(self.values('worker_entry.py')['CODE_PINS']))
 def test_distinct_fixed_units(self):self.assertNotEqual(self.values('worker_entry.py')['UNIT'],self.values('broker_entry.py')['UNIT'])
 def test_contract_binds_worker(self):
  contract=json.loads((P/'startup-contract.json').read_bytes());self.assertEqual(contract['entry_sha256'],hashlib.sha256((P/'worker_entry.py').read_bytes()).hexdigest());self.assertEqual(contract['code_pins'],self.values('worker_entry.py')['CODE_PINS'])
 def test_broker_rejects_nonroot_before_publication(self):
  with patch.object(broker_host.os,'geteuid',return_value=1000),patch.object(broker_host.a,'FixedStore') as store:
   with self.assertRaises(Exception):broker_host.run({}, {},capture_session.root_budget('a'*32))
   store.assert_not_called()
 def test_broker_rejects_bad_request_before_publication(self):
  with patch.object(broker_host.os,'geteuid',return_value=0),patch.object(broker_host.os,'getegid',return_value=0),patch.object(broker_host.a,'FixedStore') as store:
   with self.assertRaises(Exception):broker_host.run({}, {},capture_session.root_budget('a'*32))
   store.assert_not_called()
 def test_generated_entries_parse(self):
  for name in ('worker_entry.py','broker_entry.py'):ast.parse((P/name).read_text())
if __name__=='__main__':unittest.main()
