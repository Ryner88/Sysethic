"""Port relevant r1 core tests to mandatory r3 context; no obsolete v1 API tests."""
import json,pathlib,sys,unittest
from dataclasses import replace
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'regressions')]
import test_attestation as old
from operation_budget import OperationBudget
c=old.a
class Trees(old.Tree):
 def verify(self,rows=None,**kw):
  supplied=kw.pop('budget',None);b=OperationBudget(old.OP,limits=supplied.limits if supplied is not None else None)
  with b.session('preflight'):return c.Verifier(str(self.root),rows or self.rows,link_policy={r['path']:r['target_utf8'] for r in rows or self.rows if r['kind']=='symlink'},budget=b,**kw).verify()
 def test_budget_poisoned(self):
  b=OperationBudget(old.OP,limits=replace(c.Limits(),content=1))
  with self.assertRaises(c.Reject):
   with b.session('preflight'):
    v=c.Verifier(str(self.root),self.rows,link_policy={},budget=b)
    with self.assertRaises(c.Reject):v.verify()
    with self.assertRaises(c.Reject):v.verify()
 def test_mount_transition(self):
  b=OperationBudget(old.OP);original=b.mount;calls=[]
  def changed(fd):calls.append(fd);return original(fd)+(1 if len(calls)>1 else 0)
  b.mount=changed
  with self.assertRaises(c.Reject):
   with b.session('preflight'):c.Verifier(str(self.root),self.rows,link_policy={},budget=b).verify()

def legacy_publication(parent,op,raw,**kw):return c._publish_at_trusted_fd(parent,op,raw,budget=OperationBudget(op),**kw)
class Publications(old.Publication):pass
suite=unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(old.Schema),unittest.defaultTestLoader.loadTestsFromTestCase(Trees),unittest.defaultTestLoader.loadTestsFromTestCase(Publications)])
with patch.object(c,'publish',legacy_publication,create=True):result=unittest.TextTestRunner(verbosity=2).run(suite)
summary={'tests':result.testsRun,'passes':result.testsRun-len(result.failures)-len(result.errors)-len(result.skipped),'failures':len(result.failures),'errors':len(result.errors),'skips':len(result.skipped),'scope':'legacy schema/verifier/publication assertions ported to mandatory context; obsolete v1 delivery API excluded'};(P/'evidence/core-summary.json').write_text(json.dumps(summary,indent=2)+'\n');raise SystemExit(not result.wasSuccessful())
