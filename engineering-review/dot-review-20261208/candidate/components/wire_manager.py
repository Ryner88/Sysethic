"""Strict busctl JSON property decoding, separate from method out-arguments.
The pinned executable and all original PID1/kernel predicates are inherited.
"""
import re
import manager_identity as original
import attestation_core as c
def property_value(reply,kind):
 c.require(type(reply) is dict and set(reply)=={'type','data'} and reply['type']==kind,'manager_property_reply');v=reply['data']
 if kind=='s':c.require(type(v) is str and len(v.encode('utf-8'))<=8192 and '\0' not in v,'manager_property_string')
 elif kind in {'u','t'}:c.require(type(v) is int and 0<=v<=(2**(32 if kind=='u' else 64)-1),'manager_property_integer')
 elif kind=='b':c.require(type(v) is bool,'manager_property_boolean')
 elif kind=='ay':c.require(type(v) is list and len(v)<=1024 and all(type(x) is int and 0<=x<=255 for x in v),'manager_property_bytes')
 elif kind=='as':c.require(type(v) is list and len(v)<=64 and all(type(x) is str and len(x.encode('utf-8'))<=4096 and '\0' not in x for x in v),'manager_property_strings')
 elif kind=='(uo)':c.require(type(v) is list and len(v)==2 and type(v[0]) is int and 0<=v[0]<=2**32-1 and type(v[1]) is str and len(v[1])<=4096 and re.fullmatch(r'/(?:[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*)?',v[1]),'manager_property_job')
 else:raise c.Reject('manager_property_type_not_supported')
 return v
class Manager(original.Manager):
 def prop(self,owner,path,interface,name,t):
  # ControlGroup belongs to Service for these explicitly service-bound callers.
  # Adapt the inherited legacy Unit call without changing owner/path or value checks.
  # This is a fixed property schema, never a failed-query fallback.
  if name=='ControlGroup':
   c.require(interface in {'org.freedesktop.systemd1.Unit','org.freedesktop.systemd1.Service'} and t=='s','manager_control_group_interface')
   interface='org.freedesktop.systemd1.Service'
  return property_value(self.query(['get-property',owner,path,interface,name]),t)
