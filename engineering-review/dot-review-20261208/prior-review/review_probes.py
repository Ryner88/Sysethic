"""Read-only candidate review and disposable synthetic probes. No approvals."""
import pathlib,sys,os,stat,json,hashlib,unittest,socket,ast,subprocess
P=pathlib.Path('/home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/candidate-recovered-r1')
sys.path[:0]=[str(P/'components'),str(P/'tests'),str(P/'tests/fixtures')]
def audit(event,args):
 if event=='socket.connect' and getattr(args[0],'family',None) in (socket.AF_INET,socket.AF_INET6):raise AssertionError('network_forbidden')
 if event=='socket.getaddrinfo':raise AssertionError('dns_forbidden')
sys.addaudithook(audit)
import test_workflow as workflow
from tests import test_offhost_recovery as offhost
class Review(unittest.TestCase):
 def test_production_transport_requires_root_private_attempt_parent(self):
  text=(P/'original/v3_transport.py').read_text();self.assertIn("ATTEMPTS.stat().st_uid == 0 and stat.S_IMODE(ATTEMPTS.stat().st_mode) == 0o700",text)
 def test_valid_qualification_cannot_generate_spec_with_inaccessible_attempt_parent(self):
  self.assertNotEqual(os.geteuid(),0);f=workflow.WorkflowTests('test_complete_synthetic_state_machine_and_unchanged_v3_compatibility');f.setUp();self.addCleanup(f.doCleanups);pub=f.produce();attempts=workflow.w.ATTEMPTS;attempts.chmod(0)
  try:
   with self.assertRaises(PermissionError):f.generate(pub)
  finally:attempts.chmod(0o700)
  self.assertEqual(list(workflow.w.DRAFT_ROOT.iterdir()),[]);self.assertEqual(list(attempts.iterdir()),[])
 def test_completion_fixture_changes_attempt_root_to_actor_ownership(self):
  tree=ast.parse((P/'tests/root_completion.py').read_text());loop=next(n for n in ast.walk(tree) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='root');self.assertIn('w.ATTEMPTS',[ast.unparse(x) for x in loop.iter.elts]);self.assertIn('os.chown(root, 996, 987)',ast.unparse(loop))
 def test_real_age_equivalent_fixture_with_installed_trusted_binary(self):
  # Equivalent to the unchanged skipped test, with one explicit path adaptation.
  # Creates only synthetic plaintext and ciphertext; no private age key or restore.
  tool=pathlib.Path('/usr/bin/age');s=tool.lstat();self.assertTrue(stat.S_ISREG(s.st_mode));self.assertEqual((s.st_uid,s.st_gid),(0,0));self.assertFalse(s.st_mode&0o022)
  for parent in tool.parents:
   q=parent.lstat();self.assertFalse(stat.S_ISLNK(q.st_mode));self.assertEqual(q.st_uid,0);self.assertFalse(q.st_mode&0o022)
  f=offhost.OffhostTests('test_real_age_public_recipient_encryption');f.setUp();self.addCleanup(f.doCleanups);package=f.seal(tool);ciphertext=(package/'recovery.tar.gz.age').read_bytes();self.assertTrue(ciphertext.startswith(offhost.HEADER))
  for marker in (b'disposable-configuration-marker',b'inventory.json',b'SQLite format 3'):self.assertNotIn(marker,ciphertext)
if __name__=='__main__':unittest.main(verbosity=2)
