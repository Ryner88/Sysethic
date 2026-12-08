import sys,pathlib,tempfile,os,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import kernel_guard as k
import capture_session as s
import attestation_core as c
class Kernel(unittest.TestCase):
 def test_actual_read_only_kernel_policy(self):
  b=s.root_budget('a'*32);self.assertIn(k.require_ptrace_protection(b),(1,2,3));self.assertEqual(b.used['fds'],0)
 def test_disabled_policy_rejected(self):
  with patch.object(k.os,'read',return_value=b'0\n'):
   with self.assertRaises(c.Reject):k.require_ptrace_protection(s.root_budget('a'*32))
 def test_unbounded_policy_rejected(self):
  with patch.object(k.os,'read',return_value=b'1'*17):
   with self.assertRaises(c.Reject):k.require_ptrace_protection(s.root_budget('a'*32))
if __name__=='__main__':unittest.main(verbosity=2)
