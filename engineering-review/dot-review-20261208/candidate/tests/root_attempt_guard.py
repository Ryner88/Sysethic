"""Actual root-private attempt namespace; disposable fixtures only, no PID1/B2."""
import os,pathlib,sys,tempfile,unittest,subprocess
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import root_attempts as r
import workflow_common as w
import capture_session as cs
@unittest.skipUnless(os.geteuid()==os.getegid()==0,'Actual disposable root fixture authorization required')
class RootGuard(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-private-attempt-');self.addCleanup(self.tmp.cleanup);self.base=pathlib.Path(self.tmp.name);self.base.chmod(0o755);self.root=self.base/'authoritative';self.root.mkdir(mode=0o700);self.enterContext(patch.object(w,'ATTEMPTS',self.root));self.b=cs.root_budget('a'*32);self.guard=r.Guard('a'*32,self.b,'1'*64,'2'*64,lambda:True);self.path=self.root/('fresh-transport-'+'a'*32)
 def test_service_cannot_traverse_but_root_can_observe_absence(self):
  code="import os,sys\ntry:os.lstat(sys.argv[1]);sys.exit(1)\nexcept PermissionError:sys.exit(0)\nexcept FileNotFoundError:sys.exit(2)"
  p=subprocess.run(['/usr/bin/python3.12','-I','-S','-B','-c',code,str(self.path)],user=996,group=987,extra_groups=[],cwd='/',env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=10);self.assertEqual(p.returncode,0);self.guard.check('controller-start');self.assertEqual((self.root.stat().st_uid,self.root.stat().st_gid,self.root.stat().st_mode&0o777),(0,0,0o700));self.assertEqual(list(self.root.iterdir()),[])
 def test_occupied_attempt_rejected_without_changes(self):
  self.path.mkdir(mode=0o700);before=self.path.stat()
  with self.assertRaisesRegex(w.Stop,'attempt_path_occupied'):self.guard.check('controller-start')
  self.assertEqual((before.st_dev,before.st_ino),(self.path.stat().st_dev,self.path.stat().st_ino));self.assertEqual(list(self.path.iterdir()),[])
 def test_late_addition_rejected(self):
  self.guard.check('controller-start');self.guard.check('before-draft',actor=True);self.path.mkdir(mode=0o700)
  with self.assertRaisesRegex(w.Stop,'attempt_path_occupied'):self.guard.check('before-publication',actor=True)
 def test_namespace_substitution_rejected(self):
  self.guard.check('controller-start');self.root.rename(self.base/'retained');self.root.mkdir(mode=0o700)
  with self.assertRaisesRegex(w.Stop,'attempt_root_identity_changed'):self.guard.check('before-draft',actor=True)
 def test_actor_owned_attempt_root_is_rejected(self):
  os.chown(self.root,996,987)
  try:
   with self.assertRaisesRegex(w.Stop,'attempt_root_owner_mode'):self.guard.check('controller-start')
  finally:os.chown(self.root,0,0)
 def test_exhausted_budget_closes_all_descriptors(self):
  self.b.charge('metadata',self.b.limits.metadata)
  with self.assertRaises(Exception):self.guard.check('controller-start')
  self.assertEqual(self.b.used['fds'],0)
if __name__=='__main__':unittest.main(verbosity=2)
