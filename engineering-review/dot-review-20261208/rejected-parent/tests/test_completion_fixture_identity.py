"""Synthetic journal fixture identity; no root execution or PID1 evidence."""
import ast,pathlib,sys,unittest,os,copy
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_captured_qualification as f
import workflow_common as w
import captured_qualification as q
source=ast.parse((P/'tests/root_completion.py').read_text());node=next(n for n in source.body if isinstance(n,ast.FunctionDef) and n.name=='refresh_synthetic_actor_journal');namespace={'w':w};exec(compile(ast.Module(body=[node],type_ignores=[]),'<fixture-journal-helper>','exec'),namespace);refresh=namespace[node.name]
class Identity(unittest.TestCase):
 def setUp(self):
  self.fixture=f.Captured('test_exact_captured_qualification_and_v3_specification');self.fixture.setUp();self.addCleanup(self.fixture.doCleanups);self.old=copy.deepcopy(self.fixture.proof['journal_rows']);self.enterContext(patch.object(w,'WORKER_UID',996));self.enterContext(patch.object(w,'WORKER_GID',987))
 def test_original_fixture_mismatch_is_rejected(self):
  self.assertNotEqual(os.geteuid(),996)
  with self.assertRaisesRegex(w.Stop,'journal_origin_untrusted'):q.validate(self.fixture.proof)
 def test_identity_selected_before_capsule_acceptance(self):
  refresh(self.fixture,996,987);q.validate(self.fixture.proof);row=next(r for r in self.fixture.proof['journal_rows'] if r['_PID']!='1');self.assertEqual((row['_UID'],row['_GID']),('996','987'))
 def test_original_times_and_manager_provenance_preserved(self):
  refresh(self.fixture,996,987)
  for old,new in zip(self.old,self.fixture.proof['journal_rows']):
   if old['_PID']=='1':self.assertEqual(old,new)
   else:self.assertEqual({k:v for k,v in old.items() if k not in ('_UID','_GID')},{k:v for k,v in new.items() if k not in ('_UID','_GID')})
 def test_wrong_invocation_stays_rejected(self):
  refresh(self.fixture,996,987);self.fixture.proof['invocation_id']='f'*32
  with self.assertRaises(w.Stop):q.validate(self.fixture.proof)
 def test_wrong_declared_fixture_identity_rejected(self):
  with self.assertRaisesRegex(w.Stop,'fixture_actor_identity_mismatch'):refresh(self.fixture,0,0)
 def test_wrong_worker_identity_not_accepted(self):
  refresh(self.fixture,996,987)
  for r in self.fixture.proof['journal_rows']:
   if r['_PID']!='1':r['_UID']='0'
  with self.assertRaisesRegex(w.Stop,'journal_origin_untrusted'):q.validate(self.fixture.proof)
if __name__=='__main__':unittest.main(verbosity=2)
