"""Root-only handoff of consumed capture evidence; no authority issuer or CLI.
Accepts neither a publication root nor an executable from the service account.
The publisher must be called by trusted root observation code after local verify.
"""
import os
import attestation_core as c
import attestation_integration as a
import secure_directories as directories
import captured_qualification as q

def persist(store,suffix,record):
 from completion_observer import ReadStore
 c.require((type(store) is a.FixedStore or (type(store) is ReadStore and suffix in {'captured-evidence','local-verify-start','local-verify-observed'})) and suffix in {'capture-runtime','captured-evidence','finalizer-release','gate1-completion-observed','local-verify-start','local-verify-observed'} and os.geteuid()==os.getegid()==0,'capture_record_root_store');b=store.b;store._op(b.operation_id);store.check();raw=c.canonical(record);c.require(len(raw)<=1024*1024,'capture_record_size');b.charge('metadata',len(raw));name=b.operation_id+'.'+suffix+'.json';pending=name+'.pending';fd=b.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=store.fd)
 try:
  rest=memoryview(raw)
  while rest:
   count=os.write(fd,rest);c.require(count>0,'capture_record_short_write');rest=rest[count:]
  os.fsync(fd)
 finally:b.close(fd)
 directories.rename_noreplace(store.fd,pending,store.fd,name);os.fsync(store.fd);store.check();return {'name':name,'sha256':c.sha(raw)}

def publish(workflow,proof):
 from completion_observer import Authority
 c.require(type(workflow) in {a.Workflow,Authority} and os.geteuid()==os.getegid()==0,'capture_evidence_root_workflow');workflow._guard();b=workflow.b;store=workflow.store;op=b.operation_id;q.validate(proof,clock=workflow.clock);
 if type(workflow) is Authority:workflow.context(workflow.auth,proof)
 c.require(proof['operation_id']==op,'capture_evidence_operation')
 # These are root-issued, manager/peer-bound records, not mutable actor claims.
 ticket=c.parse(store._read(op+'.capture-ticket.json',16384));c.require(ticket['operation_id']==op and ticket['caller']['pid']==proof['pid'] and ticket['caller']['invocation_id']==proof['invocation_id'] and ticket['attestation_sha256']==proof['attestation_sha256'] and ticket['reference_sha256']==proof['reference_sha256'] and ticket['capture_preflight_receipt']['authorization_v2']['service_invocation_id']==proof['source_service_invocation_id'],'capture_evidence_ticket_binding')
 consumed=c.parse(store._read(op+'.capture-with-existing-attestation-only.consumed.json'));c.require(consumed['state']=='CAPTURE_PREFLIGHT_CONSUMED_NOT_TRANSPORT_AUTHORIZED' and consumed['operation_id']==op and consumed['attestation_sha256']==proof['attestation_sha256'] and consumed['authorization_sha256']==ticket['capture_authorization_sha256'],'capture_evidence_authorization_not_consumed')
 for phase in ('preflight','postcapture'):
  receipt=c.parse(store._read(op+'.deliver-'+phase+'-only.consumed.json'));grant=ticket['phase_grants'][phase];c.require(receipt['operation_id']==op and receipt['state']=='DELIVERY_RESERVED_NO_RETRY' and receipt['phase']==phase and receipt['invocation_id']==proof['invocation_id'] and receipt['unit']==proof['unit'] and receipt['authorization_sha256']==grant['authorization_sha256'] and receipt['attestation_sha256']==proof['attestation_sha256'],'capture_evidence_delivery_binding')
 runtime=c.parse(store._read(op+'.capture-runtime.json',65536));c.require(runtime['operation_id']==op and runtime['state']=='WORKER_EXIT_VERIFIED_JOURNAL_AND_BUNDLE_QUALIFICATION_REQUIRED' and runtime['pid']==proof['pid'] and runtime['invocation_id']==proof['invocation_id'] and runtime['transport_authorized'] is False,'capture_evidence_runtime');unit=runtime['unit_result'];c.require(unit['ActiveState']=='inactive' and unit['MainPID']=='0' and unit['Result']=='success' and unit['ExecMainStatus']=='0' and unit['InvocationID']==proof['invocation_id'],'capture_evidence_unit_exit')
 start=c.parse(store._read(op+'.capture-start.json',16384));c.require(start=={'format':'sysethic-capture-start-v1','operation_id':op,'backup_started_at_utc':proof['backup_started_at_utc'],'source_service_invocation_id':proof['source_service_invocation_id']},'capture_evidence_original_start')
 fd,raw=store.open_attestation(op,proof['attestation_sha256'])
 try:
  doc=c.parse(raw);c.require(doc['reference']['commit']==proof['source']['commit'] and len(doc['records'])==8191 and {r['path']:r['sha256'] for r in doc['release_reference']['members']}==proof['release_files'],'capture_evidence_approved_reference')
 finally:b.close(fd)
 origin=proof['operation_budget'];c.require(origin['started_monotonic_ns']==getattr(b,'origin_started_monotonic_ns',int(b.start*1000000000)) and origin['deadline_monotonic_ns']==b.deadline_ns and all(b.used[k]>=v for k,v in origin['used'].items()),'capture_evidence_budget_context')
 # Continuation carries cumulative counters; it cannot create a fresh deadline.
 result=dict(proof);result['operation_budget']={'started_monotonic_ns':getattr(b,'origin_started_monotonic_ns',int(b.start*1000000000)),'deadline_monotonic_ns':b.deadline_ns,'used':{k:b.used[k] for k in origin['used']}};return persist(store,'captured-evidence',result)
