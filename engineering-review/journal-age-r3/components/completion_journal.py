"""Root-owned, hash-chained completion log. No retry or repair API.
An fsync/rename failure is uncertain even if its pathname is visible. A second
writer or restarted process never adopts a prior claim automatically.
"""
import os,stat,json,hashlib
from pathlib import Path
import workflow_common as w
import secure_directories as d
ROOT_UID=0
ROOT_GID=0
STEPS=('CAPTURE_OBSERVED','JOURNAL_ACCEPTED','LOCAL_VERIFIED','QUALIFIED_AND_DRAFTED','SPECIFICATION_ADOPTED','COMPLETE')
class Journal:
 def __init__(self,operation,budget):
  w.require((os.geteuid(),os.getegid())==(ROOT_UID,ROOT_GID),'completion_root_required');self.op=w.operation(operation);w.require(budget.operation_id==self.op,'completion_budget_operation');self.b=budget;self.fd=None;self.parent=None;self.index=0;self.previous='0'*64;self.failed=False
  self.b.check()
  try:
   self.b.charge('fds',1)
   try:self.parent=d.open_directory(w.DISPATCH_ROOT)
   except BaseException:self.b._counts['fds']-=1;raise
   d.validate(self.parent,ROOT_UID,ROOT_GID,0o700)
   self.b.charge('fds',1)
   try:self.fd=d.create(self.parent,self.op,ROOT_UID,ROOT_GID)
   except BaseException:self.b._counts['fds']-=1;raise
   self.write('CLAIMED',{'automatic_retry_authorized':False})
  except BaseException:
   self.close();raise
 def check(self):
  self.b.check();w.require(not self.failed and self.fd is not None,'completion_closed_or_failed');d.same_entry(self.parent,self.op,self.fd)
  other=d.open_directory(w.DISPATCH_ROOT)
  try:w.require((os.fstat(other).st_dev,os.fstat(other).st_ino)==(os.fstat(self.parent).st_dev,os.fstat(self.parent).st_ino),'completion_root_substitution')
  finally:os.close(other)
 def write(self,state,evidence):
  self.check();w.require(type(evidence) is dict,'completion_evidence_shape');record={'format':'sysethic-gate1-completion-journal-v1','operation_id':self.op,'sequence':self.index,'state':state,'previous_sha256':self.previous,'evidence':evidence};raw=(json.dumps(record,sort_keys=True,separators=(',',':'))+'\n').encode();w.require(len(raw)<=1024*1024,'completion_record_limit');self.b.charge('metadata',len(raw));name=str(self.index).zfill(2)+'.json';pending=name+'.pending';fd=None
  try:
   self.b.charge('fds',1)
   try:fd=os.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.fd)
   except BaseException:self.b._counts['fds']-=1;raise
   remaining=memoryview(raw)
   while remaining:
    count=os.write(fd,remaining);w.require(count>0,'completion_short_write');remaining=remaining[count:]
   os.fsync(fd);self.b.close(fd);fd=None;d.rename_noreplace(self.fd,pending,self.fd,name);os.fsync(self.fd);self.check();self.previous=hashlib.sha256(raw).hexdigest();self.index+=1;return self.previous
  except BaseException:
   self.failed=True
   if fd is not None:self.b.close(fd)
   raise
 def advance(self,state,evidence):
  w.require(self.index>=1 and self.index<=len(STEPS) and STEPS[self.index-1]==state,'completion_transition');return self.write(state,evidence)
 def close(self):
  for attr in ('fd','parent'):
   fd=getattr(self,attr,None)
   if fd is not None:self.b.close(fd);setattr(self,attr,None)

 def publish_complete(self,report):
  self.check();w.require(self.index==len(STEPS)+1 and report.get('status')=='QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED' and report.get('transport_execution_authorized') is False,'completion_marker_out_of_order')
  value=dict(report,completion_journal_sha256=self.previous);raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode();self.b.charge('metadata',len(raw));fd=None
  try:
   self.b.charge('fds',1)
   try:fd=os.open('complete.json.pending',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.fd)
   except BaseException:self.b._counts['fds']-=1;raise
   rest=memoryview(raw)
   while rest:
    n=os.write(fd,rest);w.require(n>0,'completion_marker_short_write');rest=rest[n:]
   os.fsync(fd);self.b.close(fd);fd=None;d.rename_noreplace(self.fd,'complete.json.pending',self.fd,'complete.json');os.fsync(self.fd);self.check();return value
  except BaseException:
   if fd is not None:self.b.close(fd)
   # An observed publication error remains a blocking operation, even if the
   # fully written final pathname is visible after an uncertain directory fsync.
   try:self.write('HOLD',{'reason':'completion_marker_publication_uncertain','automatic_retry_authorized':False})
   except BaseException:pass
   self.failed=True;raise

def verify_complete(directory,report):
 """Authenticate actual marker bytes and synchronize validated evidence before acceptance.
 This is bounded race detection, not an atomic filesystem snapshot. An fsync
 error rejects this observation; it never authorizes retry or journal repair.
 """
 directory=w.canonical(directory);w.require(type(report) is dict,'completion_report_shape')
 w.require(directory.name==w.operation(report.get('operation_id')),'completion_directory_operation')
 names={'complete.json',*[str(i).zfill(2)+'.json' for i in range(len(STEPS)+1)]}
 parent=d.open_directory(directory.parent);root=None
 signature=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
 try:
  d.validate(parent,ROOT_UID,ROOT_GID,0o700)
  root=os.open(directory.name,d.FLAGS,dir_fd=parent);d.validate(root,ROOT_UID,ROOT_GID,0o700);d.same_entry(parent,directory.name,root)
  w.require(set(os.listdir(root))==names,'completion_namespace_uncertain');records={};identities={}
  for name in sorted(names):
   fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=root)
   try:
    before=os.fstat(fd);w.require(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid)==(ROOT_UID,ROOT_GID) and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1 and before.st_size<=1024*1024,'completion_record_identity')
    raw=bytearray()
    while len(raw)<=1024*1024:
     chunk=os.read(fd,min(65536,1024*1024+1-len(raw)))
     if not chunk:break
     raw.extend(chunk)
    w.require(len(raw)==before.st_size and signature(before)==signature(os.fstat(fd))==signature(os.stat(name,dir_fd=root,follow_symlinks=False)),'completion_record_changed')
    records[name]=bytes(raw);identities[name]=signature(before)
    os.fsync(fd)
    w.require(signature(before)==signature(os.fstat(fd)),'completion_record_changed')
   finally:os.close(fd)
  marker=w.parse(records['complete.json']);w.require(marker==report,'completion_marker_report_mismatch')
  w.require(marker.get('status')=='QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED' and marker.get('transport_execution_authorized') is False,'completion_marker_authority')
  previous='0'*64
  for index,state in enumerate(('CLAIMED',*STEPS)):
   raw=records[str(index).zfill(2)+'.json'];row=w.parse(raw);w.exact(row,{'format','operation_id','sequence','state','previous_sha256','evidence'})
   w.require(row['format']=='sysethic-gate1-completion-journal-v1' and row['operation_id']==marker['operation_id'] and type(row['sequence']) is int and row['sequence']==index and row['state']==state and row['previous_sha256']==previous,'completion_chain_invalid');previous=w.digest(raw)
  expected=dict(marker);expected.pop('completion_journal_sha256',None);w.require(previous==w.hash_value(marker.get('completion_journal_sha256')) and row['evidence']==expected,'completion_anchor_invalid')
  os.fsync(root);os.fsync(parent)
  w.require(set(os.listdir(root))==names,'completion_namespace_uncertain')
  for name,before in identities.items():w.require(before==signature(os.stat(name,dir_fd=root,follow_symlinks=False)),'completion_record_changed')
  d.same_entry(parent,directory.name,root)
  other=d.open_directory(directory.parent)
  try:w.require(d.identity(os.fstat(other))==d.identity(os.fstat(parent)),'completion_root_substitution')
  finally:os.close(other)
  return True
 finally:
  if root is not None:os.close(root)
  os.close(parent)
