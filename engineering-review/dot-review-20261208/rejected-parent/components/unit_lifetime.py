"""Keep a transient unit loaded on one persistent, authenticated D-Bus client.
A busctl-per-query RefUnit is insufficient: its reference dies with the client.
Only fixed qualification units are accepted. This module never starts a unit.
"""
import os,ctypes,stat
from pathlib import Path
import attestation_core as c
from managed_bus import Manager
from startup_launcher import held
LIBRARY='/usr/lib/x86_64-linux-gnu/libsystemd.so.0.38.0'
LIBRARY_SHA='b10be60fc80ea6910df1b253658e638bd29f3d1aeeb3798006fc66972366cb94'
UNITS={'saaoe-qualification-capture.service','saaoe-qualification-finalize.service'}
class Client:
 def __init__(self,budget):
  self.b=budget;self.bus=ctypes.c_void_p();self.lib=None;self.reserved=False;fd=None
  budget.charge('metadata',1024*1024);budget.charge('fds',1)
  try:fd,_=held(Path(LIBRARY),LIBRARY_SHA,1024*1024)
  except BaseException:budget._counts['fds']-=1;raise
  try:self.lib=ctypes.CDLL('/proc/self/fd/'+str(fd))
  finally:budget.close(fd)
  signatures={'sd_bus_new':([ctypes.POINTER(ctypes.c_void_p)],ctypes.c_int),'sd_bus_set_address':([ctypes.c_void_p,ctypes.c_char_p],ctypes.c_int),'sd_bus_set_bus_client':([ctypes.c_void_p,ctypes.c_int],ctypes.c_int),'sd_bus_start':([ctypes.c_void_p],ctypes.c_int),'sd_bus_set_method_call_timeout':([ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int),'sd_bus_get_fd':([ctypes.c_void_p],ctypes.c_int),'sd_bus_call_method':([ctypes.c_void_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p),ctypes.c_char_p],ctypes.c_int),'sd_bus_message_get_sender':([ctypes.c_void_p],ctypes.c_char_p),'sd_bus_message_unref':([ctypes.c_void_p],ctypes.c_void_p),'sd_bus_close':([ctypes.c_void_p],None),'sd_bus_unref':([ctypes.c_void_p],ctypes.c_void_p)}
  for name,(args,result) in signatures.items():function=getattr(self.lib,name);function.argtypes=args;function.restype=result
  try:
   self.ok(self.lib.sd_bus_new(ctypes.byref(self.bus)));self.ok(self.lib.sd_bus_set_address(self.bus,b'unix:path=/run/dbus/system_bus_socket'));self.ok(self.lib.sd_bus_set_bus_client(self.bus,1));self.ok(self.lib.sd_bus_set_method_call_timeout(self.bus,2000000));budget.charge('fds',1);self.reserved=True;self.ok(self.lib.sd_bus_start(self.bus));fd=self.lib.sd_bus_get_fd(self.bus);c.require(fd>2 and stat.S_ISSOCK(os.fstat(fd).st_mode),'unit_reference_socket')
  except BaseException:self.close();raise
 def ok(self,result):self.b.check();c.require(type(result) is int and result>=0,'unit_reference_native_failure');return result
 def reference(self,owner,unit):
  c.require(unit in UNITS and type(owner) is str and owner.startswith(':'),'unit_reference_destination');reply=ctypes.c_void_p();self.b.charge('metadata',4096)
  try:
   self.ok(self.lib.sd_bus_call_method(self.bus,owner.encode(),b'/org/freedesktop/systemd1',b'org.freedesktop.systemd1.Manager',b'RefUnit',None,ctypes.byref(reply),b's',ctypes.c_char_p(unit.encode())));c.require(reply.value is not None and self.lib.sd_bus_message_get_sender(reply)==owner.encode(),'unit_reference_sender')
  finally:
   if reply.value is not None:self.lib.sd_bus_message_unref(reply)
 def close(self):
  if self.lib is not None and self.bus.value is not None:self.lib.sd_bus_close(self.bus);self.lib.sd_bus_unref(self.bus);self.bus=ctypes.c_void_p()
  if self.reserved:self.b._counts['fds']-=1;self.reserved=False
class Lease:
 def __init__(self,budget,unit,*,pid=None,invocation=None):
  c.require(os.geteuid()==os.getegid()==0 and unit in UNITS,'unit_reference_root_fixed_unit');self.b=budget;self.client=None;self.closed=False;manager=Manager(budget);owner=manager.owner();path=manager.scalar(manager.call(owner,'/org/freedesktop/systemd1','org.freedesktop.systemd1.Manager','GetUnit','s',unit),'o');ui='org.freedesktop.systemd1.Unit';si='org.freedesktop.systemd1.Service';c.require(manager.prop(owner,path,ui,'Id','s')==unit,'unit_reference_identity');raw=manager.prop(owner,path,ui,'InvocationID','ay');c.require(type(raw) is list and len(raw)==16 and any(raw),'unit_reference_invocation');self.invocation=bytes(raw).hex();self.pid=manager.prop(owner,path,si,'MainPID','u');c.require((pid is None or self.pid==pid) and (invocation is None or self.invocation==invocation),'unit_reference_operation_binding')
  try:
   self.client=Client(budget);self.client.reference(owner,unit);c.require(manager.owner()==owner and manager.prop(owner,path,ui,'InvocationID','ay')==raw,'unit_reference_manager_changed')
  except BaseException:self.close();raise
 def close(self):
  if self.client is not None:self.client.close();self.client=None
  self.closed=True
