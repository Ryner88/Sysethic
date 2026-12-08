"""Data-only helper bridge to an independently authenticated attestation.

No Git process, config, index, hooks or object store is consulted. This library
is NOT an authorization/launcher: the trusted bootstrap must authenticate caller,
consume capture authorization, deliver the root-owned descriptor, and provide
phase authorizations. No production CLI exists here.
"""
import hashlib,os,stat,time
import attestation_core as c
import supplemental_namespace as namespace
import deployment_identity as location
from operation_budget import OperationBudget

APPROVED_COMMIT='a9e4ed59ae91d9964e5a5d1d7f8a2c44536222cb'

class AttestedRelease:
 def __init__(self,fd,schema,*,anchors,budget,release_paths,authorize_phase,operation_guard=None):
  c.require(type(budget) is OperationBudget and callable(authorize_phase),'authorized_operation_context_required');c.require(operation_guard is None or callable(operation_guard),'operation_guard_required');self.operation_guard=operation_guard
  c.require(type(anchors) is dict and set(anchors)=={'operation_id','attestation_sha256','reference_sha256','policy_sha256','capture_authorization_sha256'},'capture_anchor_schema')
  for k in ['attestation_sha256','reference_sha256','policy_sha256','capture_authorization_sha256']:c.require(type(anchors[k]) is str and __import__('re').fullmatch('[a-f0-9]{64}',anchors[k]),'capture_anchor_hash')
  c.require(anchors['operation_id']==budget.operation_id,'capture_operation_mismatch')
  c.require(not getattr(budget,'_attested_release_claimed',False),'capture_view_budget_reuse');budget._attested_release_claimed=True
  raw,_=c.readonly_bytes(fd,budget,uid=0,gid=0)
  self.doc=c.validate(raw,schema,expected_digest=anchors['attestation_sha256'],expected_operation=anchors['operation_id'],approved_reference_digest=anchors['reference_sha256'],approved_policy_digest=anchors['policy_sha256'])
  self.b=budget;self.anchors=dict(anchors);self.authorize=authorize_phase;self.root=self.doc['deployment']['root'];location.APPROVED_LOCATION.declared(self.root);self.rows={r['path']:r for r in self.doc['records']};self.phase=0;self.failed=False;self.closed=False;self.blobs={};self.expected_calls={};self.blob_calls={};self.last_verified_tracked=0
  c.require(self.doc['reference']['commit']==APPROVED_COMMIT,'capture_commit_not_approved')
  c.require(type(release_paths) in (set,frozenset) and 0<len(release_paths)<=256,'release_allowlist_bound')
  members=self.doc['release_reference']['members'];c.require(len(members)==len(release_paths) and {r['path'] for r in members}==release_paths,'release_reference_exact')
  for member in members:
   r=self.rows.get(member['path']);c.require(r is not None and r['kind']=='file' and r['sha256']==member['sha256'] and r['size_bytes']==member['size_bytes'],'release_record_binding');oid=r['git_blob_oid']
   if oid in self.blobs:c.require(self.blobs[oid]['sha256']==r['sha256'] and self.blobs[oid]['size_bytes']==r['size_bytes'],'ambiguous_blob_identity')
   else:self.blobs[oid]=r
   self.expected_calls[oid]=self.expected_calls.get(oid,0)+1
 def check(self):
  self.b.check()
  if self.operation_guard is not None:self.operation_guard()
  self.b.check()
 def _checkpoint(self,phase):
  expected={'operation_id':self.b.operation_id,'phase':phase,'scope':'capture-with-existing-attestation-only','attestation_sha256':self.anchors['attestation_sha256'],'capture_authorization_sha256':self.anchors['capture_authorization_sha256']}
  # The trusted bootstrap performs the already-approved Consumer.run path.
  # Do not create another lease or reset its authoritative operation budget.
  proof=self.authorize(phase,dict(expected))
  c.require(type(proof) is dict and set(proof)=={'binding','verification','budget'} and proof['binding']==expected and proof['budget'] is self.b,'capture_phase_authorization')
  result=proof['verification'];c.require(type(result) is dict and result.get('status')=='VERIFIED_NONATOMIC' and result.get('records')==len(self.rows) and result.get('atomic_consistency') is False,'complete_reference_required')
  c.require(phase in self.b._leases and self.b._lease is None,'authoritative_phase_verification_required')
  tracked=result.get('used',{}).get('tracked');c.require(type(tracked) is int and tracked>=self.last_verified_tracked+2*len(self.rows) and tracked<=self.b.used['tracked'],'phase_record_accounting')
  observed=result.get('observed_since_monotonic');c.require(type(observed) in (int,float) and 0<=time.monotonic()-observed<=60,'phase_verification_stale');self.last_verified_tracked=tracked
  self.check();return result
 def _blob(self,oid):
  c.require(oid in self.blobs and self.blob_calls.get(oid,0)<self.expected_calls[oid],'release_blob_not_authorized_or_repeated');row=self.blobs[oid];self.blob_calls[oid]=self.blob_calls.get(oid,0)+1;chain=c.open_root(self.root,self.b);fd=None
  try:
   self.b.charge('directories',len(chain));location.APPROVED_LOCATION.lineage(chain,self.b);parent=chain[-1][2];mount=self.b.mount(parent)
   for part in c.path_parts(row['path'])[:-1]:
    self.b.charge('directories',1);n=self.b.open(part,c.D,dir_fd=parent)
    try:self.b.st();c.require(self.b.mount(n)==mount,'release_mount_transition');entry=os.stat(part,dir_fd=parent,follow_symlinks=False);c.require(c.signature(os.fstat(n))==c.signature(entry),'release_parent_substitution')
    except BaseException:self.b.close(n);raise
    # Keep a bounded lineage for both initial and final path reconciliation.
    chain.append((parent,part,n,c.signature(entry)));parent=n
   name=c.path_parts(row['path'])[-1];self.b.st();before=os.stat(name,dir_fd=parent,follow_symlinks=False);c.require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==row['size_bytes']<=self.b.limits.file,'release_file_type_size');fd=self.b.open(name,c.F,dir_fd=parent);c.require(c.signature(os.fstat(fd))==c.signature(before) and self.b.mount(fd)==mount,'release_open_substitution');data=bytearray()
   while len(data)<before.st_size:
    size=min(65536,before.st_size-len(data));self.b.charge('content',size);part=os.read(fd,size);c.require(bool(part),'release_truncated');data.extend(part)
   raw=bytes(data);c.require(c.sha(raw)==row['sha256'] and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==oid,'release_content_changed');self.b.st();c.require(c.signature(os.fstat(fd))==c.signature(before)==c.signature(os.stat(name,dir_fd=parent,follow_symlinks=False)),'release_file_changed');c.check_lineage(chain,self.b);return raw
  finally:
   if fd is not None:self.b.close(fd)
   for _,_,f,_ in reversed(chain):self.b.close(f)
 def run(self,args):
  c.require(not self.closed and not self.failed,'attested_release_poisoned');self.check()
  try:
   if args==['rev-parse','HEAD'] and self.phase in (0,4):
    self.phase+=1;return (self.doc['reference']['commit']+'\n').encode()
   if args==['status','--porcelain','--untracked-files=no'] and self.phase in (1,5):
    phase='preflight' if self.phase==1 else 'postcapture';self._checkpoint(phase);self.phase+=1;return b'' # Physical tracked-tree proof, never Git-index cleanliness.
   if args==['ls-tree','-rz',self.doc['reference']['commit']] and self.phase==2:
    self.phase=3;chunks=[]
    for row in self.doc['records']:
     item=(row['git_mode']+' blob '+row['git_blob_oid']+'\t'+row['path']).encode()+b'\0';self.b.charge('metadata',len(item));chunks.append(item)
    return b''.join(chunks)
   if type(args) is list and len(args)==3 and args[:2]==['cat-file','blob'] and self.phase==3:
    raw=self._blob(args[2])
    if self.blob_calls==self.expected_calls:self.phase=4
    return raw
   raise c.Reject('unexpected_attested_helper_command_or_order')
  except BaseException:self.failed=True;self.b.abort();raise
 def finish(self):c.require(not self.failed and self.phase==6 and self.blob_calls==self.expected_calls,'attested_capture_incomplete')
 def close(self):self.closed=True
