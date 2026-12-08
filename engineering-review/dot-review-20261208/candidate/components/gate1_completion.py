"""Post-capture root controller. No capture, unit launch, Git, network or retry.
Use only an independently reviewed root-created capture capsule. A mutable actor
cannot supply the capsule path, scope, time, source identity or expected digest.
This module is library-only and cannot authorize its own invocation.
"""
import os,functools
from pathlib import Path
import workflow_common as w
import captured_qualification as captured
import specification_generator as generator
import privileged_adoption as adoption
import privileged_dispatcher as dispatcher
from completion_journal import Journal
from operation_budget import OperationBudget
import stat
import root_attempts

def actor(auth,start,call,boot_id,offhost,*,proof_fd,proof_sha256,authorization_sha256):
 def preflight():
  with offhost.upload_lock(dispatcher.OFFHOST_ROOT):generator.scan_journals(dispatcher.OFFHOST_ROOT,offhost)
  return call('PREFLIGHT',[])
 pub=captured.finish({'operation_id':auth['operation_id']},proof_fd,proof_sha256,binding_check=lambda:call('BINDING',[]),preflight=preflight)
 request={**pub,'producer_receipt_path':pub['receipt_path'],'producer_receipt_sha256':pub['receipt_sha256'],**adoption.uploader_authority(auth)}
 request.pop('receipt_path');request.pop('receipt_sha256')
 generated=generator.generate(request,specification_directory=w.DRAFT_ROOT/auth['operation_id'],output=dispatcher.OFFHOST_ROOT,offhost=offhost,binding_check=lambda:call('BINDING',[]),helper_check=lambda:call('HELPERS',[]),recipient_check=lambda:call('RECIPIENT',[]),attempt_observer=lambda phase:call('ATTEMPT',[phase]),attempt_binding={'authorization_sha256':authorization_sha256,'capture_evidence_sha256':proof_sha256})
 return {'publication':pub,'generated':{k:generated[k] for k in ('specification_path','specification_sha256')}}

class Observed:
 def __init__(self,auth,proof,context_check):
  self.auth=auth;self.proof=proof;self.op=auth['operation_id'];self.start=proof['backup_started_at_utc'];self.boot_id=proof['boot_id'];self.bundle=w.SNAPSHOTS/('.qualification-'+self.op)/'capture'/proof['bundle_id'];self.correlated=captured.validate(proof);self.verified_artifacts=proof['artifact_sha256'];self.local_verified_at=proof['local_verified_at_utc'];self.check=context_check
 def context(self):w.require(callable(self.check) and self.check(self.auth,self.proof) is True,'completion_current_context_required');return True
 def binding(self):self.context();return dict(w.PRODUCTION)
 def recipient(self):self.context();return w.CONTRACT['RECIPIENT']
 def helper_pins(self):self.context();return {'offhost':w.CONTRACT['OFFHOST_SHA'],'recovery':w.CONTRACT['RECOVERY_SHA']}
 def attempt(self,phase):
  w.require(getattr(self,'attempt_guard',None) is not None,'attempt_root_guard_required');return self.attempt_guard.check(phase,actor=True)
 def capture(self,*args):raise w.Stop('completion_cannot_recapture')
 def journal(self,*args):raise w.Stop('completion_cannot_replace_journal')
 def verify(self,*args):raise w.Stop('completion_cannot_replace_verification')

def require_root():w.require(os.geteuid()==os.getegid()==0,'completion_authenticated_root_required')

def complete(authorization_fd,authorization_sha256,proof_fd,proof_sha256,*,budget,offhost,context_check):
 require_root();w.require(type(budget) is OperationBudget,'completion_operation_budget_required');budget.check()
 # Authorization FD uses the same protected regular-file contract as the capsule.
 import attestation_core as c
 raw,_=c.readonly_bytes(authorization_fd,budget,uid=0,gid=0);w.require(len(raw)<=16384 and w.digest(raw)==w.hash_value(authorization_sha256),'completion_authorization_hash');auth=dispatcher.authorization(w.parse(raw));proof=captured.read_capsule(proof_fd,proof_sha256)
 w.require(auth['operation_id']==budget.operation_id==proof['operation_id'] and auth['service_invocation_id']==proof['source_service_invocation_id'],'completion_authorization_binding');w.require(proof['operation_id']!='133fedbee82d3ddfa7d4e7bd50339ebe','historical_operation_forbidden');w.require(w.timestamp(auth['authorized_at_utc'])<=w.timestamp(proof['backup_started_at_utc'])<=w.timestamp(proof['capture_completed_at_utc'])<=w.timestamp(auth['expires_at_utc']),'capture_outside_authorization')
 origin=proof['operation_budget'];w.require(int(budget.start*1000000000)<=origin['started_monotonic_ns'] and budget.deadline_ns<=origin['deadline_monotonic_ns'] and all(budget.used[k]>=v for k,v in origin['used'].items()),'completion_budget_reset_or_extension');budget.check()
 w.require(budget.limits.metadata<=128*1024*1024 and budget.limits.fds<=16 and budget.limits.content<=256*1024*1024,'completion_partition');backend=Observed(auth,proof,context_check);backend.context();attempts=root_attempts.Guard(backend.op,budget,authorization_sha256,proof_sha256,backend.context);backend.attempt_guard=attempts;attempts.check('controller-start')
 # Reserve a bounded worst-case number of full artifact read passes across the
 # trusted actor and root adoption code. No refund or alternate larger profile.
 total=0
 for name in proof['artifact_sha256']:
  path=backend.bundle/name;info=path.lstat();w.require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=64*1024*1024,'completion_artifact_type_or_size');total+=info.st_size
 budget.charge('content',32*total);journal=Journal(budget.operation_id,budget)
 try:
  journal.advance('CAPTURE_OBSERVED',{'capture_evidence_sha256':proof_sha256,'authorization_sha256':authorization_sha256,'attestation_sha256':proof['attestation_sha256'],'reference_sha256':proof['reference_sha256'],'backup_started_at_utc':backend.start,'finalizer_identity':getattr(budget,'finalizer_identity',None)})
  journal.advance('JOURNAL_ACCEPTED',{'invocation_id':proof['invocation_id'],'boot_id':proof['boot_id'],'journal':backend.correlated})
  journal.advance('LOCAL_VERIFIED',{'artifact_sha256':backend.verified_artifacts,'verified_at_utc':backend.local_verified_at})
  # Account a conservative finite metadata reservation for actor-side metadata,
  # receipt/specification files, bounded RPC frames and publication bookkeeping.
  budget.charge('metadata',16*1024*1024)
  worker=functools.partial(actor,proof_fd=proof_fd,proof_sha256=proof_sha256,authorization_sha256=authorization_sha256)
  result=dispatcher._root_actor_session(auth,backend.start,backend,offhost,actor_function=worker,captured=True,handoff_fd=proof_fd,budget=budget)
  attempts.actor_observed();attempts.check('before-seal')
  result=dispatcher._bind_actor_result(result,backend,backend.start,approved_uploader=adoption.uploader_authority(auth));journal.advance('QUALIFIED_AND_DRAFTED',result)
  root=adoption.seal_actor_specification(result['generated']['specification_path'],result['generated']['specification_sha256'],backend.op,start_bound=backend.start,expected_artifacts=backend.verified_artifacts,approved_uploader=adoption.uploader_authority(auth),context_check=backend.context)
  handoff=adoption.handoff_to_actor(root['specification_path'],root['specification_sha256'],backend.op,start_bound=backend.start,expected_artifacts=backend.verified_artifacts,approved_uploader=adoption.uploader_authority(auth),context_check=backend.context)
  observation=attempts.check('after-adoption')
  journal.advance('SPECIFICATION_ADOPTED',{'root_specification':root,'actor_handoff':handoff,'attempt_observation':observation});attempts.check('completion');backend.context();budget.check();report={'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','operation_id':backend.op,'backup_started_at_utc':backend.start,'publication':result['publication'],'root_specification':root,'actor_handoff':handoff,'capture_evidence_sha256':proof_sha256,'transport_execution_authorized':False};journal.advance('COMPLETE',report)
  # Existing v3 pending-workspace checks require this exact completion filename.
  return journal.publish_complete(report)
 except BaseException:
  budget.abort();raise
 finally:journal.close()

def current_boot_id():return Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-','')

def continuation_budget(proof_fd,proof_sha256):
 """Restore only root-authenticated spent counters and the original deadline.
 A later process receives less remaining time, never a fresh 240-second window.
 The exclusive completion guard remains the independent single-use boundary.
 """
 require_root();proof=captured.read_capsule(proof_fd,proof_sha256);w.require(proof['boot_id']==current_boot_id(),'completion_boot_changed')
 import capture_session
 budget=capture_session.root_budget(proof['operation_id']);origin=proof['operation_budget'];budget.start=min(budget.start,(origin['started_monotonic_ns']-1024)/1000000000);budget.restrict_deadline_ns(min(budget.deadline_ns,origin['deadline_monotonic_ns']));budget.charge('metadata',1024*1024)
 for key,value in origin['used'].items():budget.charge(key,value)
 budget.check();return budget
