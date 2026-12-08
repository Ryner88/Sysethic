"""Descriptor-safe data facade for unchanged v3 validator code objects.
No source execution, monkey-patching of the approved runner, or application path
insertion. Each validation gets a private globals dictionary and filesystem view.
"""
import os,stat,types,hashlib
from pathlib import PosixPath,Path
import workflow_common as w
import secure_directories as directories
import v3_semantics as original
class Stream:
 def __init__(self,path):
  self.path=Path(path);self.parent=directories.open_directory(self.path.parent);self.fd=None;self.stream=None;self.count=0
  try:
   self.fd=os.open(self.path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self.parent);self.before=os.fstat(self.fd);i=self.before;w.require(stat.S_ISREG(i.st_mode) and (i.st_uid,i.st_gid)==(w.WORKER_UID,w.WORKER_GID) and stat.S_IMODE(i.st_mode)==0o600 and i.st_nlink==1 and i.st_size<=64*1024*1024,'private_artifact_descriptor');self.stream=os.fdopen(self.fd,'rb');self.fd=None
  except BaseException:
   if self.fd is not None:os.close(self.fd)
   os.close(self.parent);raise
 def readable(self):return True
 def readinto(self,buffer):
  limit=min(len(buffer),self.before.st_size-self.count)
  if limit<=0:return 0
  count=self.stream.readinto(memoryview(buffer)[:limit]);self.count+=count;return count
 def read(self,amount=-1):
  limit=self.before.st_size-self.count
  if amount>=0:limit=min(limit,amount)
  raw=self.stream.read(limit);self.count+=len(raw);return raw
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
 def close(self):
  try:
   sig=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns);w.require(sig(self.before)==sig(os.fstat(self.stream.fileno()))==sig(os.stat(self.path.name,dir_fd=self.parent,follow_symlinks=False)),'artifact_descriptor_changed');other=directories.open_directory(self.path.parent)
   try:w.require((os.fstat(other).st_dev,os.fstat(other).st_ino)==(os.fstat(self.parent).st_dev,os.fstat(self.parent).st_ino),'artifact_parent_changed')
   finally:os.close(other)
  finally:self.stream.close();os.close(self.parent)
class SafePath(PosixPath):
 def open(self,mode='r',*args,**kwargs):
  w.require(mode=='rb' and not args and not kwargs,'validator_read_only_mode');return Stream(self)
 def read_bytes(self):return read_data(self)
def read_data(path):
 with Stream(path) as stream:
  w.require(stream.before.st_size<=1024*1024,'metadata_size_limit');raw=stream.read();w.require(len(raw)==stream.before.st_size,'metadata_read_size');return raw

def module():
 namespace=dict(original.__dict__);namespace['Path']=SafePath
 for name,value in original.__dict__.items():
  if isinstance(value,types.FunctionType) and value.__module__==original.__name__:
   clone=types.FunctionType(value.__code__,namespace,value.__name__,value.__defaults__,value.__closure__);clone.__kwdefaults__=value.__kwdefaults__;namespace[name]=clone
 return types.SimpleNamespace(**namespace)
