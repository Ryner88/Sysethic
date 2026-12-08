"""Fixture namespace tests only; no UID transitions or production access."""
import ast,pathlib,tempfile,os,sys,unittest
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import workflow_common as w
TREE=ast.parse((P/'tests/root_completion.py').read_text())
class Paths(unittest.TestCase):
 def test_attempt_parent_excluded_from_actor_ownership_list(self):
  loops=[n for n in ast.walk(TREE) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='root'];self.assertEqual(len(loops),1);self.assertNotIn('w.ATTEMPTS',[ast.unparse(n) for n in loops[0].iter.elts])
 def test_root_fixture_asserts_private_empty_attempt_namespace(self):
  text=ast.unparse(TREE);self.assertIn('w.ATTEMPTS.stat().st_uid',text);self.assertIn('list(w.ATTEMPTS.iterdir()), []',text);self.assertIn('(0, 0, 448)',text)
 def test_inaccessible_parent_fails_before_attempt_allocation(self):
  self.assertNotEqual(os.geteuid(),0)
  with tempfile.TemporaryDirectory(prefix='sysethic-inaccessible-attempt-') as directory:
   parent=pathlib.Path(directory)/'attempts';parent.mkdir(mode=0o700);target=parent/('fresh-transport-'+'a'*32);parent.chmod(0)
   try:
    with self.assertRaises(PermissionError):w.no_links(target)
   finally:parent.chmod(0o700)
   self.assertFalse(target.exists());self.assertEqual(list(parent.iterdir()),[])
 def test_private_searchable_parent_does_not_create_attempt(self):
  with tempfile.TemporaryDirectory(prefix='sysethic-searchable-attempt-') as directory:
   parent=pathlib.Path(directory)/'attempts';parent.mkdir(mode=0o700);target=parent/('fresh-transport-'+'a'*32);self.assertEqual(w.no_links(target),target);self.assertFalse(target.exists());self.assertEqual(list(parent.iterdir()),[])
if __name__=='__main__':unittest.main(verbosity=2)
