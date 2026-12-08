"""Systemd commands modeled; no real unit, native parser or production data."""
import pathlib,sys,os,types,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_startup_launcher as fixtures
import isolated_verify as v
import attestation_core as c
class Verify(unittest.TestCase):
 def setUp(self):
  self.f=fixtures.Launcher('test_exact_pinned_unit_and_entry');self.f.setUp();self.addCleanup(self.f.doCleanups);self.addCleanup(self.f.tearDown);self.w=self.f.f.w;self.authority=types.SimpleNamespace(b=self.w.b,store=self.w.store,_guard=self.w._guard);self.parent=self.f.f.storage/(self.w.b.operation_id+'.verification');self.parent.mkdir(mode=0o700);self.bundle=self.parent/'20261203T000000Z-ffffffff';self.bundle.mkdir(mode=0o700);p=self.parent/'expectation.json';p.write_bytes(c.canonical({'bundle':self.bundle.name}));p.chmod(0o600);self.commands=[]
  def run(instance,tool,args,timeout):
   self.commands.append((tool,args));return (0,b'LoadState=not-found\n') if tool=='/usr/bin/systemctl' else (0,c.canonical({'bundle':self.bundle.name,'commit':v.w.PRODUCTION['commit'],'integrity':'ok','schema_preflight':'ok'}))
  self.enterContext(patch.object(v.startup_launcher.Commands,'run',run));self.persist=self.enterContext(patch.object(v.capture_evidence,'persist',return_value={}))
 def call(self):
  with patch.object(v.os,'geteuid',return_value=0),patch.object(v.os,'getegid',return_value=0):return v.run(self.authority,self.bundle)
 def test_fixed_uid996_readonly_unit(self):
  self.assertEqual(self.call()['integrity'],'ok');args=self.commands[-1][1];self.assertIn('--property=User=saaoe',args);self.assertIn('--property=CapabilityBoundingSet=',args);self.assertIn('--property=PrivateNetwork=yes',args);self.assertIn('--wait',args);self.assertIn('/run/credentials/'+v.UNIT+'/entry.py',args);self.assertIn('--property=BindReadOnlyPaths='+str(self.bundle)+':'+v.VIEW+'/'+self.bundle.name,args)
 def test_wrong_input_parent_rejected(self):
  self.bundle=self.f.f.root/self.bundle.name
  with self.assertRaises(c.Reject):self.call()
  self.assertEqual(self.commands,[])
 def test_missing_expectation_prevents_start(self):
  (self.parent/'expectation.json').unlink()
  with self.assertRaises(FileNotFoundError):self.call()
  self.assertEqual(self.commands,[])
 def test_wrong_expectation_prevents_start(self):
  (self.parent/'expectation.json').write_bytes(c.canonical({'bundle':'wrong'}))
  with self.assertRaises(c.Reject):self.call()
  self.assertEqual(self.commands,[])
 def test_occupied_unit_not_reused(self):
  with patch.object(v.startup_launcher.Commands,'run',return_value=(0,b'LoadState=loaded\n')):
   with self.assertRaises(c.Reject):self.call()
  self.persist.assert_not_called()
 def test_command_failure_is_uncertain_no_success(self):
  self.persist.side_effect=OSError('fixture durable claim failure')
  with self.assertRaises(OSError):self.call()
  self.assertFalse(any(tool=='/usr/bin/systemd-run' for tool,args in self.commands))
if __name__=='__main__':unittest.main(verbosity=2)
