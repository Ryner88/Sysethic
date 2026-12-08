"""Commands captured, no systemd execution; root identity modeled explicitly."""
import sys,pathlib,os,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_startup_launcher as fixture
import finalizer_launcher as l
import attestation_core as c
class Launcher(unittest.TestCase):
 def setUp(self):
  self.f=fixture.Launcher('test_exact_pinned_unit_and_entry');self.f.setUp();self.addCleanup(self.f.doCleanups);self.addCleanup(self.f.tearDown);self.w=self.f.f.w;self.op=self.w.b.operation_id;self.runtime={'operation_id':self.op,'authorization_v2_sha256':'a'*64,'state':'WORKER_EXIT_VERIFIED_JOURNAL_AND_BUNDLE_QUALIFICATION_REQUIRED'};self.digest=c.sha(c.canonical(self.runtime));self.enterContext(patch.object(self.w.store,'_read',side_effect=lambda *args:c.canonical(self.runtime)));self.commands=[]
  def command(instance,tool,args,timeout):
   self.commands.append((tool,args));return ((0,b'LoadState=loaded\nMainPID=4242\nInvocationID='+b'a'*32+b'\nActiveState=activating\n') if 'MainPID' in args else (0,b'LoadState=not-found\n')) if tool=='/usr/bin/systemctl' else (0,b'')
  self.enterContext(patch.object(l.startup_launcher.Commands,'run',command))
 def call(self):
  with patch.object(l.os,'geteuid',return_value=0),patch.object(l.os,'getegid',return_value=0):return l.launch(self.w,'a'*64,self.digest)
 def test_fixed_finalizer_only(self):
  result=self.call();self.assertFalse(result['transport_authorized']);starts=[x for x in self.commands if x[0]=='/usr/bin/systemd-run'];self.assertEqual(len(starts),1);tool,args=starts[0];self.assertEqual(tool,'/usr/bin/systemd-run');self.assertIn('--unit='+l.completion_profile.UNIT,args);self.assertIn('finalize',args);self.assertNotIn('transport',args);self.assertTrue((self.f.f.storage/(self.op+'.finalizer-start.claim.json')).exists())
 def test_duplicate_claim_prevents_second_start(self):
  self.call()
  with self.assertRaises(FileExistsError):self.call()
  self.assertEqual(sum(t=='/usr/bin/systemd-run' for t,_ in self.commands),1)
 def test_wrong_runtime_authorization(self):
  self.runtime['authorization_v2_sha256']='f'*64;self.digest=c.sha(c.canonical(self.runtime))
  with self.assertRaises(c.Reject):self.call()
  self.assertFalse(any(t=='/usr/bin/systemd-run' for t,_ in self.commands))
 def test_hash_substitution(self):
  self.digest='0'*64
  with self.assertRaises(c.Reject):self.call()
  self.assertFalse(any(t=='/usr/bin/systemd-run' for t,_ in self.commands))
 def test_occupied_unit_rejected(self):
  with patch.object(l.startup_launcher.Commands,'run',return_value=(0,b'LoadState=loaded\n')):
   with self.assertRaises(c.Reject):self.call()
if __name__=='__main__':unittest.main(verbosity=2)
