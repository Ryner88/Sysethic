"""Broker control/completion tests with synthetic trusted observations only."""
import pathlib,sys,tempfile,unittest,json,types,os
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components')]
import startup_runtime as r
import attestation_core as c
import capture_session as session
class Runtime(unittest.TestCase):
 def setUp(self):
  self.b=session.root_budget('1'*32);self.started={'pid':4242,'invocation_id':'a'*32};self.doc={'operation_id':'1'*32,'capture_authorization_sha256':'b'*64,'phase_authorizations':{'preflight':'c'*64,'postcapture':'d'*64}};self.caller={'pid':4242,'invocation_id':'a'*32,'unit':session.UNIT};self.root=types.SimpleNamespace(b=self.b,clock=lambda:None,store=types.SimpleNamespace(_read=lambda *args:c.canonical(self.doc),load=lambda *args:{'caller':self.caller}));self.commands=types.SimpleNamespace(run=lambda *args,**kw:(0,b'LoadState=loaded\nActiveState=inactive\nMainPID=0\nInvocationID='+b'a'*32+b'\nResult=success\nExecMainStatus=0\n'))
 def test_control_exact(self):self.assertEqual(r.control(self.root,self.started),self.doc)
 def test_control_wrong_operation(self):
  self.doc['operation_id']='2'*32
  with self.assertRaises(c.Reject):r.control(self.root,self.started)
 def test_control_wrong_caller_pid(self):
  self.caller['pid']=4243
  with self.assertRaises(c.Reject):r.control(self.root,self.started)
 def test_control_wrong_caller_invocation(self):
  self.caller['invocation_id']='0'*32
  with self.assertRaises(c.Reject):r.control(self.root,self.started)
 def test_control_wrong_scope_unit(self):
  self.caller['unit']='unapproved.service'
  with self.assertRaises(c.Reject):r.control(self.root,self.started)
 def test_control_missing_phase(self):
  self.doc['phase_authorizations'].pop('postcapture')
  with self.assertRaises(c.Reject):r.control(self.root,self.started)
 def test_control_invalid_digest(self):
  self.doc['capture_authorization_sha256']='not-a-hash'
  with self.assertRaises(c.Reject):r.control(self.root,self.started)
 def test_success_requires_exact_invocation(self):self.assertEqual(r.completed(self.commands,self.started,self.b)['ExecMainStatus'],'0')
 def test_restarted_unit_not_accepted(self):
  self.started['invocation_id']='0'*32
  with self.assertRaises(c.Reject):r.completed(self.commands,self.started,self.b)
 def test_failed_exit_not_accepted(self):
  self.commands.run=lambda *args,**kw:(0,b'LoadState=loaded\nActiveState=inactive\nMainPID=0\nInvocationID='+b'a'*32+b'\nResult=exit-code\nExecMainStatus=1\n')
  with self.assertRaises(c.Reject):r.completed(self.commands,self.started,self.b)
 def test_unloaded_unit_not_inferred_success(self):
  self.commands.run=lambda *args,**kw:(0,b'LoadState=not-found\nActiveState=inactive\nMainPID=0\nInvocationID='+b'a'*32+b'\nResult=success\nExecMainStatus=0\n')
  with self.assertRaises(c.Reject):r.completed(self.commands,self.started,self.b)
 def test_expired_root_budget_blocks_completion(self):
  self.b.start-=241
  with self.assertRaises(c.Reject):r.completed(self.commands,self.started,self.b)
if __name__=='__main__':unittest.main(verbosity=2)
