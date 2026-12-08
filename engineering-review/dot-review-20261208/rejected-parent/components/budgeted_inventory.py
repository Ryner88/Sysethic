"""Bind unchanged trusted metadata-reader bytecode to operation-scoped I/O.
No source loading, application imports, sys.path changes or metadata execution.
Only qualification functions already loaded from the authenticated code package
are cloned; their global I/O names refer to this budget's private facade.
"""
import os,types
import inventory_reader as original
import attestation_core as c
from operation_budget import OperationBudget

class Entries:
 def __init__(self,fd,budget):
  self.b=budget;self.closed=False;budget.charge('directories',1);budget.charge('fds',1)
  try:self.iterator=os.scandir(fd)
  except BaseException:budget._counts['fds']-=1;raise
 def __enter__(self):return self
 def __iter__(self):return self
 def __next__(self):
  self.b.check();entry=next(self.iterator);self.b.charge('namespace',1);self.b.charge('metadata',len(os.fsencode(entry.name))+1);return entry
 def __exit__(self,*unused):self.close()
 def close(self):
  if not self.closed:
   try:self.iterator.close()
   finally:self.b._counts['fds']-=1;self.closed=True

class Filesystem:
 def __init__(self,budget):self.b=budget
 def __getattr__(self,name):
  if name.startswith('O_') and type(getattr(os,name,None)) is int:return getattr(os,name)
  if name=='fspath':return os.fspath
  if name=='path':return types.SimpleNamespace(normpath=os.path.normpath)
  raise c.Reject('inventory_io_not_allowlisted')
 def open(self,path,flags,*,dir_fd=None):
  if flags&os.O_DIRECTORY:self.b.charge('directories',1)
  return self.b.open(path,flags,dir_fd=dir_fd) if dir_fd is not None else self.b.open(path,flags)
 def close(self,fd):self.b.close(fd)
 def stat(self,*args,**kwargs):self.b.st();return os.stat(*args,**kwargs)
 def fstat(self,fd):self.b.st();return os.fstat(fd)
 def read(self,fd,size):self.b.charge('metadata',size);result=os.read(fd,size);self.b.check();return result
 def scandir(self,fd):return Entries(fd,self.b)

def _reader(budget):
 c.require(type(budget) is OperationBudget,'inventory_operation_budget');budget.check();reads=getattr(budget,'_capture_inventory_reads',0);c.require(reads<2,'capture_inventory_read_reuse');budget._capture_inventory_reads=reads+1
 namespace=dict(original.__dict__)
 for name,value in original.__dict__.items():
  if type(value) is types.FunctionType and value.__globals__ is original.__dict__:
   clone=types.FunctionType(value.__code__,namespace,value.__name__,value.__defaults__,value.__closure__);clone.__kwdefaults__=dict(value.__kwdefaults__ or {});namespace[name]=clone
 c.require(type(namespace.get('production_inventory')) is types.FunctionType and type(namespace.get('read_inventory')) is types.FunctionType,'inventory_trusted_functions_required')
 namespace['os']=Filesystem(budget);namespace['mount']=budget.mount
 return namespace

def production_inventory(budget):
 try:result=_reader(budget)['production_inventory']();budget.check();return result
 except BaseException:budget.abort();raise

def read_inventory(site,*,budget,**kwargs):
 """Disposable fixture/general reader; capture calls only the fixed production API."""
 try:result=_reader(budget)['read_inventory'](site,**kwargs);budget.check();return result
 except BaseException:budget.abort();raise
