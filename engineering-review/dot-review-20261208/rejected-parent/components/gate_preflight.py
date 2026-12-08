"""Mandatory root-approved fresh preflight, distinct from capture authority.
This reader cannot create acceptance evidence or manufacture a source witness.
"""
import re
import attestation_core as c
import workflow_common as w
COMMIT='a9e4ed59ae91d9964e5a5d1d7f8a2c44536222cb'
FIELDS={'format','operation_id','observed_at_utc','attestation_sha256','source_service_invocation_id','source_service_pid','database','deployment_commit','tracked_entries','release_files','application_packages_sha256','namespace_policy_sha256','capacity','service','timer','locks_and_operations_clear','kernel_source_binding','reviewer_id'}
def validate(record,auth,document,source_pid,attestation_sha256,clock):
 c.require(type(record) is dict and set(record)==FIELDS,'preflight_acceptance_schema');c.require(record['format']=='sysethic-gate1-preflight-acceptance-v1' and record['operation_id']==auth['operation_id'] and record['attestation_sha256']==attestation_sha256,'preflight_operation_binding');c.require(type(record['reviewer_id']) is str and 0<len(record['reviewer_id'])<=128 and not any(ord(x)<32 for x in record['reviewer_id']),'preflight_operator_acceptance')
 observed=w.timestamp(record['observed_at_utc']);c.require(0<=(clock()-observed).total_seconds()<=60 and observed<=w.timestamp(auth['authorized_at_utc']),'preflight_stale_or_unaccepted_time')
 c.require(record['source_service_invocation_id']==auth['service_invocation_id'] and type(record['source_service_pid']) is int and record['source_service_pid']==source_pid,'preflight_source_service_binding');c.require(record['database']==document['deployment']['source_database'],'preflight_source_database_binding');c.require(record['deployment_commit']==document['reference']['commit']==COMMIT and record['tracked_entries']==document['reference']['record_count']==8191 and record['release_files']==len(document['release_reference']['members'])==36,'preflight_deployment_reference');c.require(record['application_packages_sha256']=='888b612ec8dc6f13a59609b6533c580f71814c2ad3f12a1f7229ced247ec61f3','preflight_inventory');c.require(record['namespace_policy_sha256']==document['policy']['untracked_namespace_policy_sha256'],'preflight_namespace_policy')
 c.require(record['service']=={'ActiveState':'active','NRestarts':0} and record['timer']=={'ActiveState':'inactive','UnitFileState':'disabled'} and record['locks_and_operations_clear'] is True,'preflight_service_timer_or_operations')
 cap=record['capacity'];c.require(type(cap) is dict and set(cap)=={'available_bytes','reserve_bytes','maximum_working_allocation_bytes','content_budget_pass','storage_pass'} and all(type(cap[k]) is int and cap[k]>=0 for k in ('available_bytes','reserve_bytes','maximum_working_allocation_bytes')) and cap['content_budget_pass'] is True and cap['storage_pass'] is True and cap['reserve_bytes']>=1024**3 and cap['available_bytes']-cap['maximum_working_allocation_bytes']>=cap['reserve_bytes'],'preflight_capacity')
 witness=record['kernel_source_binding'];c.require(type(witness) is dict and set(witness)=={'evidence_sha256','event_pid','device','inode','uid','gid','mode','event_descriptor_held_during_fstat','event_type','observed_at_utc','contents_read'},'preflight_kernel_witness_schema');c.require(type(witness['evidence_sha256']) is str and re.fullmatch('[a-f0-9]{64}',witness['evidence_sha256']) and witness['event_pid']==source_pid and witness['device']==record['database']['device'] and witness['inode']==record['database']['inode'] and witness['uid']==996 and witness['gid']==987 and witness['mode']=='0o600' and witness['event_descriptor_held_during_fstat'] is True and witness['event_type']=='FAN_OPEN' and witness['contents_read'] is False,'preflight_kernel_witness_binding');c.require(w.timestamp(witness['observed_at_utc'])<=w.timestamp(auth['source_binding_verified_at_utc'])<=w.timestamp(auth['authorized_at_utc']) and 0<=(clock()-w.timestamp(witness['observed_at_utc'])).total_seconds()<=60,'preflight_kernel_witness_stale');return True

def require_accepted(workflow,auth,document,source_pid,attestation_sha256):
 # Authenticate both independent acceptances before starting any worker.
 from finalizer_launcher import FINALIZER_ENTRY_SHA
 from startup_launcher import STAGE,held
 import types,os
 workflow.b.charge('fds',1)
 try:fd,source=held(STAGE/'operator_entry.py',FINALIZER_ENTRY_SHA,65536)
 except BaseException:workflow.b._counts['fds']-=1;raise
 try:module=types.ModuleType('approved_gate1_acceptance_reader');exec(compile(source,str(STAGE/'operator_entry.py'),'exec'),module.__dict__)
 finally:workflow.b.close(fd)
 workflow.b.charge('metadata',128*1024);workflow.b.charge('fds',4)
 try:module.IO_BUDGET=workflow.b;module.authenticate(module.approvals())
 finally:workflow.b._counts['fds']-=4
 raw=workflow.store._read(workflow.b.operation_id+'.preflight-acceptance.json',65536);return validate(c.parse(raw),auth,document,source_pid,attestation_sha256,workflow.clock)
