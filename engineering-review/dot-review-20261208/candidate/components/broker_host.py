"""PID1 root host for the existing publication and capture authorization stages.
No provisioning, authorization issuer, retry or transport implementation exists.
Publication-only authority never starts a worker; a later valid v2 capture grant
must exist before startup_runtime can invoke systemd-run.
"""
import os,time,json
import attestation_core as c
import attestation_integration as a
import capture_session as session
import startup_runtime
import startup_bridge
from managed_bus import release as release_manager

def wait_capture_control(workflow):
 b=workflow.b;name=b.operation_id+'.gate1-control.json'
 while True:
  b.check();workflow.store.check();b.st()
  try:os.stat(name,dir_fd=workflow.store.fd,follow_symlinks=False)
  except FileNotFoundError:time.sleep(.05);continue
  control=c.parse(workflow.store._read(name,16384));c.require(type(control) is dict and set(control)=={'operation_id','authorization_v2_sha256'} and control['operation_id']==b.operation_id and type(control['authorization_v2_sha256']) is str and __import__('re').fullmatch('[a-f0-9]{64}',control['authorization_v2_sha256']),'broker_capture_control');return control

def fixed_authorization(operation,budget):
 chain=c.open_root(str(session.legacy.w.AUTH_ROOT),budget)
 try:
  for _,_,fd,_ in chain:
   info=os.fstat(fd);budget.st();c.require((info.st_uid,info.st_gid)==(0,0) and not info.st_mode&0o022,'broker_authorization_root')
  fd=budget.open(operation+'.json',c.F,dir_fd=chain[-1][2])
  try:
   raw,identity=c.readonly_bytes(fd,budget,uid=0,gid=0);c.require(len(raw)<=16384 and c.signature(os.stat(operation+'.json',dir_fd=chain[-1][2],follow_symlinks=False))==identity,'broker_authorization_substitution');c.check_lineage(chain,budget);return fd
  except BaseException:budget.close(fd);raise
 finally:
  for _,_,fd,_ in reversed(chain):budget.close(fd)

def run(request,schema,budget):
 c.require(os.geteuid()==os.getegid()==0,'broker_host_root');c.require(type(request) is dict and set(request)=={'format','operation_id','schema_sha256','publish_authorization_sha256','attestation_sha256'} and request['format']=='sysethic-gate1-broker-v1' and request['operation_id']==budget.operation_id and c.sha(c.canonical(schema))==request['schema_sha256'],'broker_host_request')
 for key in ('publish_authorization_sha256','attestation_sha256'):c.require(type(request[key]) is str and __import__('re').fullmatch('[a-f0-9]{64}',request[key]),'broker_host_hash')
 startup_bridge._broker_pid(os.getpid(),budget);store=None;authorization=None
 try:
  store=a.FixedStore(budget);workflow=a.Workflow(store,schema);fd=budget.open(budget.operation_id+'.attestation-input.json',c.F,dir_fd=store.fd)
  try:material,_=c.readonly_bytes(fd,budget,uid=0,gid=0);c.require(c.sha(material)==request['attestation_sha256'],'broker_attestation_input_hash')
  finally:budget.close(fd)
  workflow.publish(budget.operation_id,request['publish_authorization_sha256'],material)
  print(json.dumps({'state':'ATTESTATION_PUBLISHED_CAPTURE_AUTHORIZATION_REQUIRED','operation_id':budget.operation_id,'attestation_sha256':request['attestation_sha256']}),flush=True)
  control=wait_capture_control(workflow);authorization=fixed_authorization(budget.operation_id,budget)
  runtime=startup_runtime.capture(workflow,authorization,control['authorization_v2_sha256'],request['attestation_sha256'])
  import finalizer_launcher
  completion=finalizer_launcher.launch(workflow,control['authorization_v2_sha256'],runtime['runtime_receipt_sha256'])
  report=finalizer_launcher.wait(workflow,completion)
  return {'capture':runtime,'completion':report,'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','transport_authorized':False}
 except BaseException:budget.abort();raise
 finally:
  if authorization is not None:budget.close(authorization)
  lease=getattr(locals().get('workflow',None),'_finalizer_unit_lease',None)
  if lease is not None:lease.close()
  if store is not None:store.close()
  release_manager(budget)
