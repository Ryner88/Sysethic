"""Root-only, operation-bound absence observations. Never allocates an attempt.
Observations are not reservations or transport authority. Existing v3 exclusive
attempt creation remains the final concurrency boundary at authorized transport.
"""
import os,stat
import attestation_core as c
import workflow_common as w
from operation_budget import OperationBudget
ROOT_UID=0
ROOT_GID=0
ACTOR_PHASES=('before-draft','before-publication')
ROOT_PHASES=('controller-start','before-seal','after-adoption','completion')
def open_root(path,budget):
 # Register each FD before charging/fstat so exhaustion cannot leak an opened FD.
 chain=[]
 try:
  fd=budget.open('/',c.D);chain.append((None,None,fd,None));chain[-1]=(None,None,fd,budget.sig(fd))
  for name in path.parts[1:]:
   child=budget.open(name,c.D,dir_fd=fd);chain.append((fd,name,child,None));identity=budget.sig(child);budget.st();w.require(c.signature(os.stat(name,dir_fd=fd,follow_symlinks=False))==identity,'attempt_path_substitution');chain[-1]=(fd,name,child,identity);fd=child
  return chain
 except BaseException:
  for _,_,fd,_ in reversed(chain):budget.close(fd)
  raise

class Guard:
 def __init__(self,operation,budget,authorization_sha256,capture_evidence_sha256,context_check):
  w.require((os.geteuid(),os.getegid())==(ROOT_UID,ROOT_GID),'attempt_root_required');self.op=w.operation(operation);w.require(self.op!='133fedbee82d3ddfa7d4e7bd50339ebe' and type(budget) is OperationBudget and budget.operation_id==self.op and callable(context_check),'attempt_root_context');self.b=budget;self.context=context_check;self.binding={'authorization_sha256':w.hash_value(authorization_sha256),'capture_evidence_sha256':w.hash_value(capture_evidence_sha256)};self.actor_phases=[];self.root_phases=[];self.identity=None
 def check(self,phase,*,actor=False):
  w.require((os.geteuid(),os.getegid())==(ROOT_UID,ROOT_GID),'attempt_root_required');self.b.check();w.require(self.context() is True,'attempt_current_context')
  phases=ACTOR_PHASES if actor else ROOT_PHASES;seen=self.actor_phases if actor else self.root_phases;w.require(len(seen)<len(phases) and type(phase) is str and phase==phases[len(seen)],'attempt_observation_order')
  root=w.canonical(w.ATTEMPTS);chain=open_root(root,self.b)
  try:
   self.b.charge('directories',len(chain));self.b.charge('metadata',1024);fd=chain[-1][2];info=os.fstat(fd);w.require(stat.S_ISDIR(info.st_mode) and (info.st_uid,info.st_gid)==(ROOT_UID,ROOT_GID) and stat.S_IMODE(info.st_mode)==0o700,'attempt_root_owner_mode');mount=self.b.mount(fd)
   for _,_,parent,_ in chain:w.require(self.b.mount(parent)==mount,'attempt_root_mount_boundary')
   identity=(info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode),mount)
   w.require(self.identity is None or identity==self.identity,'attempt_root_identity_changed')
   try:os.stat('fresh-transport-'+self.op,dir_fd=fd,follow_symlinks=False)
   except FileNotFoundError:pass
   else:raise w.Stop('attempt_path_occupied')
   c.check_lineage(chain,self.b);after=os.fstat(fd);w.require((after.st_dev,after.st_ino,after.st_uid,after.st_gid,stat.S_IMODE(after.st_mode))==identity[:5],'attempt_root_identity_changed');self.identity=identity;seen.append(phase)
   return {'format':'sysethic-root-attempt-observation-v1','operation_id':self.op,'attempt_directory':str(root/('fresh-transport-'+self.op)),'phase':phase,**self.binding,'transport_authorized':False}
  finally:
   for _,_,fd,_ in reversed(chain):self.b.close(fd)
 def actor_observed(self):w.require(self.actor_phases==list(ACTOR_PHASES),'attempt_actor_observations_missing')
