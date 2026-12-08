"""Persistent client ABI/sender/lease tests. All D-Bus calls are modeled."""
import sys,pathlib,ctypes,types,os,unittest
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import unit_lifetime as u
import capture_session as cs
import attestation_core as c
class Lifetime(unittest.TestCase):
 def setUp(self):self.b=cs.root_budget('a'*32)
 def test_installed_library_hash_and_symbols(self):
  fd,_=u.held(pathlib.Path(u.LIBRARY),u.LIBRARY_SHA,1024*1024)
  try:
   library=ctypes.CDLL('/proc/self/fd/'+str(fd))
   for name in ('sd_bus_new','sd_bus_start','sd_bus_call_method','sd_bus_get_fd','sd_bus_close','sd_bus_unref'):self.assertTrue(hasattr(library,name))
  finally:os.close(fd)
 def client(self,sender=b':1.0',status=0):
  client=u.Client.__new__(u.Client);client.b=self.b;client.bus=ctypes.c_void_p(1);client.reserved=False;self.calls=[]
  def call(*args):self.calls.append(args);args[6]._obj.value=42;return status
  client.lib=types.SimpleNamespace(sd_bus_call_method=call,sd_bus_message_get_sender=lambda ptr:sender,sd_bus_message_unref=lambda ptr:None,sd_bus_close=lambda ptr:None,sd_bus_unref=lambda ptr:None);return client
 def test_fixed_refunit_and_authenticated_sender(self):
  client=self.client();client.reference(':1.0','saaoe-qualification-capture.service');self.assertEqual(self.calls[0][4],b'RefUnit');self.assertEqual(self.calls[0][1],b':1.0')
 def test_forged_sender_denied(self):
  with self.assertRaises(c.Reject):self.client(b':1.999').reference(':1.0','saaoe-qualification-capture.service')
 def test_native_error_fail_closed(self):
  with self.assertRaises(c.Reject):self.client(status=-1).reference(':1.0','saaoe-qualification-capture.service')
 def test_arbitrary_unit_denied(self):
  with self.assertRaises(c.Reject):self.client().reference(':1.0','saaoe.service')
 def test_expired_budget_prevents_reference(self):
  self.b.start-=241
  with self.assertRaises(c.Reject):self.client().reference(':1.0','saaoe-qualification-capture.service')
 def test_nonroot_lease_rejected_before_bus(self):
  with patch.object(u.os,'geteuid',return_value=996),patch.object(u,'Client') as client:
   with self.assertRaises(c.Reject):u.Lease(self.b,'saaoe-qualification-capture.service')
   client.assert_not_called()
 def test_tail_reservation_is_cumulative(self):
  before=self.b.used['metadata'];self.b.reserve_root_tail(16*1024*1024);self.assertEqual(self.b.used['metadata'],before+16*1024*1024)
  with self.assertRaises(c.Reject):self.b.reserve_root_tail(16*1024*1024)
 def test_tail_reads_cannot_exceed_reserved_partition(self):
  self.b.reserve_root_tail(16*1024*1024)
  with self.assertRaises(c.Reject):self.b.charge('metadata',15*1024*1024+1)
 def test_conserved_operation_partitions(self):
  worker=cs.worker_budget('a'*32);self.assertEqual(self.b.limits.metadata+worker.limits.metadata,512*1024*1024);self.assertEqual(self.b.limits.content+worker.limits.content,2304*1024*1024);self.assertEqual(self.b.limits.fds+worker.limits.fds,64)
if __name__=='__main__':unittest.main(verbosity=2)
