"""Single cumulative owner. Leases are views, never replenishing counters."""
import contextlib,time,threading,math
from dataclasses import fields
from dataclasses import replace
import attestation_core as c
class OperationBudget(c.Budget):
 def __init__(self,operation_id,*,limits=None):
  c.require(__import__('re').fullmatch('[a-f0-9]{32}',operation_id) is not None,'budget_operation')
  maximum=replace(c.Limits(),content=2304*1024*1024,metadata=512*1024*1024,directories=16384,namespace=131072,seconds=240)
  requested=maximum if limits is None else limits
  c.require(type(requested) is c.Limits,'budget_profile_type')
  effective={}
  for field in fields(maximum):
   value=getattr(requested,field.name);ceiling=getattr(maximum,field.name)
   c.require(type(value) in (int,float) and math.isfinite(value) and value>=0,'budget_profile_value')
   if field.name not in {'seconds','final_pass_seconds'}:c.require(type(value) is int,'budget_profile_integer')
   # Overrides are reductions only. Oversized requests are capped, so the
   # original independent boundary assertions remain valid without alteration.
   effective[field.name]=min(value,ceiling)
  super().__init__(c.Limits(**effective))
  self._deadline_ns=int(self.start*1000000000)+int(self.limits.seconds*1000000000);self._mutex=threading.RLock();self.operation_id=operation_id;self._counts.update(tracked=0,symlinks=0);self._lease=None;self._leases=set();self._closed=False;self._root_stage=None;self._root_stages=set();self._metadata_tail_start=None;self._metadata_tail_allowance=None
 @property
 def deadline_ns(self):return min(self._deadline_ns,int(self.start*1000000000)+int(self.limits.seconds*1000000000))
 def restrict_deadline_ns(self,deadline):
  with self._mutex:
   self.check();c.require(type(deadline) is int and 0<deadline<=self.deadline_ns,'budget_deadline_extension');self._deadline_ns=deadline;self.check()
 def check(self):
  c.require(not self._closed,'budget_closed');super().check();c.require(time.monotonic_ns()<=self.deadline_ns,'operation_absolute_deadline')
  if self._lease:
   elapsed=time.monotonic()-self._lease[1];c.require(elapsed<=90,'session_duration')
 def charge(self,key,n):
  self.check()
  caps={'tracked':65536,'symlinks':32}
  if key in caps:
   c.require(type(n) is int and n>=0,'budget_charge')
   if self.used[key]+n>caps[key]:self.failed=True;raise c.Reject(key+'_budget')
   self._counts[key]+=n
  else:super().charge(key,n)
  if self._metadata_tail_start is not None and self.used['metadata']-self._metadata_tail_start>self._metadata_tail_allowance:self.failed=True;raise c.Reject('broker_tail_metadata_budget')
  if self._root_stage and self.used['metadata']-self._root_stage[1]>16*1024*1024:self.failed=True;raise c.Reject('root_stage_metadata_budget')
  if self._lease:
   before=self._lease[2]
   for k,cap in {'metadata':128*1024*1024,'content':1024*1024*1024,'directories':8192,'namespace':65536,'tracked':32768,'symlinks':16}.items():
    if self.used[k]-before[k]>(160*1024*1024 if k=='metadata' else cap):self.failed=True;raise c.Reject('session_'+k+'_budget')
 @contextlib.contextmanager
 def session(self,name):
  with self._mutex:
   self.check();c.require(name in {'preflight','postcapture'} and name not in self._leases and self._lease is None,'session_reuse_or_nested');self._leases.add(name);self._lease=(name,time.monotonic(),dict(self.used))
   try:yield self;self.check()
   except BaseException:self.failed=True;raise
   finally:self._lease=None
 def abort(self):self.failed=True
 def finish(self):self.check();c.require(self.used['fds']==0,'descriptor_leak');self._closed=True

 @contextlib.contextmanager
 def root_stage(self,name):
  with self._mutex:
   self.check();c.require(name in {'publication','capture','delivery-preflight','delivery-postcapture'} and name not in self._root_stages and self._root_stage is None and self._lease is None,'root_stage_reuse')
   self._root_stages.add(name);self._root_stage=(name,0 if len(self._root_stages)==1 else self.used['metadata'])
   try:yield self;self.check()
   except BaseException:self.failed=True;raise
   finally:self._root_stage=None

 def reserve_root_tail(self,amount):
  self.check();c.require(self._metadata_tail_start is None and type(amount) is int and amount==16*1024*1024,'broker_tail_reservation');self.charge('metadata',amount);self._metadata_tail_start=self.used['metadata'];self._metadata_tail_allowance=amount-1024*1024
