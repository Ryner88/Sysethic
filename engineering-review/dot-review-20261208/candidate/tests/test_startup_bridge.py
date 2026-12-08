"""Synthetic fixed-endpoint and IPC tests. No units or production workflows."""
import pathlib,sys,os,socket,tempfile,unittest,json,array,stat
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components')]
import startup_bridge as s
import attestation_core as c
from operation_budget import OperationBudget
class Frames(unittest.TestCase):
 def setUp(self):
  self.b=OperationBudget('1'*32);self.left,self.right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);self.addCleanup(self.left.close);self.addCleanup(self.right.close);self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=pathlib.Path(self.tmp.name)/'synthetic';self.path.write_bytes(b'data');self.fd=os.open(self.path,os.O_RDONLY);self.addCleanup(os.close,self.fd)
 def test_plain_frame(self):
  s.send(self.left,{'type':'fixture'},self.b);value,rights=s.receive(self.right,self.b,rights=0);self.assertEqual(value,{'type':'fixture'});self.assertEqual(rights,[]);self.assertEqual(self.b.used['fds'],0)
 def test_real_readonly_descriptor_transfer(self):
  s.send(self.left,{'type':'fixture'},self.b,self.fd);value,fds=s.receive(self.right,self.b,rights=1)
  try:self.assertEqual(os.read(fds[0],4),b'data')
  finally:self.b.close(fds[0])
  self.assertEqual(self.b.used['fds'],0)
 def test_unexpected_descriptor_rejected_and_closed(self):
  s.send(self.left,{'type':'fixture'},self.b,self.fd)
  with self.assertRaises(c.Reject):s.receive(self.right,self.b,rights=0)
  self.assertEqual(self.b.used['fds'],0)
 def test_two_descriptors_rejected(self):
  self.left.sendmsg([b'{}'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[self.fd,self.fd]))])
  with self.assertRaises(c.Reject):s.receive(self.right,self.b,rights=1)
  self.assertEqual(self.b.used['fds'],0)
 def test_received_fd_budget_failure_not_refunded(self):
  self.b.charge('fds',self.b.limits.fds);s.send(self.left,{},self.b,self.fd)
  with self.assertRaises(c.Reject):s.receive(self.right,self.b,rights=1)
  self.assertEqual(self.b.used['fds'],self.b.limits.fds)
 def test_truncated_packet_rejected(self):
  self.left.send(b'x'*(s.MAX_FRAME+2))
  with self.assertRaises(c.Reject):s.receive(self.right,self.b,rights=0)
 def test_duplicate_json_fields_rejected(self):
  self.left.send(b'{"op":1,"op":2}')
  with self.assertRaises(c.Reject):s.receive(self.right,self.b,rights=0)
 def test_non_root_socket_peer_rejected(self):
  if os.geteuid()==0:self.skipTest('non-root fixture')
  with self.assertRaisesRegex(c.Reject,'broker_peer'):s.broker_identity(self.left,self.b)
 def test_operation_path_injection_rejected(self):
  with self.assertRaises(c.Reject):s.worker('../unsafe',{})
 def test_startup_accounting_wrong_context_rejected(self):
  with self.assertRaisesRegex(c.Reject,'budget_binding'):s.worker('2'*32,{},budget=self.b)
 def test_startup_metadata_overflow_rejected_before_endpoint(self):
  with self.assertRaisesRegex(c.Reject,'accounting_bound'):s.worker('1'*32,{},startup_accounting={'metadata':21*1024**2,'directories':1,'fds_peak':1})
 def test_unapproved_endpoint_permissions_rejected(self):
  # Directory owner policy is checked against real metadata in disposable /tmp.
  with patch.object(s,'SOCKET_ROOT',self.tmp.name):
   with self.assertRaises(c.Reject):s.Endpoint(self.b)
  self.assertEqual(self.b.used['fds'],0)
 def test_existing_socket_identity_cannot_be_redefined(self):
  endpoint=s.Endpoint.__new__(s.Endpoint);endpoint.socket_identity=(1,2,3,4,5)
  with patch.object(endpoint,'check',side_effect=c.Reject('startup_socket_substitution')):
   with self.assertRaisesRegex(c.Reject,'substitution'):endpoint.socket_stat()
if __name__=='__main__':unittest.main(verbosity=2)
