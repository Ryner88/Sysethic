"""Synthetic protocol integration. PID1 and root ownership modeled explicitly.
SCM_RIGHTS transport, Consumer verification, shared budget, pinned helper and SQLite
backup execute for real in disposable fixtures. No systemd/production operations.
"""
import pathlib,sys,os,socket,array,threading,json,datetime,copy,unittest,contextlib,io,time
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_attested_release as f
import capture_session as cs
import attestation_integration as ai
c=f.c
class SessionTests(unittest.TestCase):
 def setUp(self):
  self.case=f.ReleaseTests('test_pinned_helper_one_real_sqlite_backup');self.case.setUp();self.addCleanup(self.case.doCleanups);x=self.case;x.b=cs.worker_budget(f.OP)
  self.time=datetime.datetime.now(datetime.timezone.utc);t=self.time.isoformat();end=(self.time+datetime.timedelta(seconds=240)).isoformat();self.doc=x.document();self.doc['implementations']['recovery_helper_sha256']=f.adapter.RECOVERY_SHA;self.doc['implementations']['trusted_interpreter_sha256']=cs.legacy.PYTHON_SHA256;self.raw=c.canonical(self.doc);self.rootfile=x.root/'authority.json';self.rootfile.write_bytes(self.raw);self.rootfile.chmod(0o600)
  v2={'format':'sysethic-coordinated-authorization-v2','operation_id':f.OP,'scope':'one-capture-local-qualification-and-specification-only','authorized_at_utc':t,'expires_at_utc':end,'uploader_key_name':'sysethic-production-uploader-fixture','uploader_key_id_sha256':'1'*64,'uploader_expiration_utc':(self.time+datetime.timedelta(hours=3)).isoformat(),'service_invocation_id':'d'*32,'source_binding_verified_at_utc':t}
  caller={'pid':os.getpid(),'uid':996,'gid':987,'start_ticks':1,'unit':cs.UNIT,'invocation_id':'f'*32,'cgroup':'/system.slice/'+cs.UNIT,'job_id':0,'job_path':'/'}
  self.ticket={'budget_duration_ns':240000000000,'schema_sha256':c.sha(c.canonical(x.schema)),'source_service_pid':4242,'budget_started_monotonic_ns':int(self.case.b.start*1000000000),'format':'sysethic-capture-session-v2','operation_id':f.OP,'caller':caller,'issued_at_utc':t,'expires_at_utc':end,'deployment_root':str(x.repo),'attestation_sha256':c.sha(self.raw),'reference_sha256':self.doc['authority']['approved_reference_bundle_sha256'],'policy_sha256':self.doc['policy']['approved_policy_sha256'],'capture_authorization_sha256':'e'*64,'capture_preflight_receipt':{'operation_id':f.OP,'authorization_v2':v2,'attestation_sha256':c.sha(self.raw),'transport_authorized':False},'phase_grants':{}}
  for i,phase in enumerate(('preflight','postcapture')):self.ticket['phase_grants'][phase]={'phase':phase,'authorization_sha256':str(i+1)*64,'nonce':str(i+3)*64,'issued_at_utc':t,'expires_at_utc':end,**{k:self.ticket[k] for k in ('operation_id','attestation_sha256','reference_sha256','policy_sha256')}}
  for name,value in [('DEPLOYMENT',str(x.repo)),('DATABASE',str(x.db)),('OUTPUT_ROOT',x.root),('ACTOR',(os.geteuid(),os.getegid())),('TRACKED_LINKS',{})]:self.enterContext(patch.object(cs,name,value))
  # Fixed operation workspace only, provisioned by the disposable fixture.
  opdir=x.root/('.qualification-'+f.OP);opdir.mkdir(mode=0o700);new=opdir/'capture';x.output.rename(new);x.output=new
  self.identity=self.enterContext(patch.object(cs.WorkerSession,'_identity'))
  self.source=self.enterContext(patch.object(cs,'check_source_invocation',return_value=4242))
  self.enterContext(patch.object(ai,'ROOT_UID',os.geteuid()));self.enterContext(patch.object(ai,'ROOT_GID',os.getegid()))
  def reader(fd,budget,**kwargs):
   self.assertIn(kwargs,({'uid':0,'gid':0},{'uid':os.geteuid(),'gid':os.getegid()}));return x.real_readonly(fd,budget,uid=os.geteuid(),gid=os.getegid())
  self.enterContext(patch.object(c,'readonly_bytes',side_effect=reader))
  self.enterContext(patch.object(f.adapter,'load_helper',return_value=x.helper));self.enterContext(patch.object(cs.budgeted_inventory,'production_inventory',side_effect=lambda budget:copy.deepcopy(x.inventory)))
  self.threads=[];self.errors=[];self.connections=[];self.responses=[];self.enterContext(patch.object(cs,'now',side_effect=lambda:datetime.datetime.now(datetime.timezone.utc)))
 def tearDown(self):
  for q in self.connections:
   try:q.close()
   except OSError:pass
  for t in self.threads:t.join(2);self.assertFalse(t.is_alive())
  self.assertEqual(self.errors,[])
 def connect(self,phase):
  actor,broker=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);self.connections.extend([actor,broker]);broker.settimeout(2)
  def send():
   fd=None
   try:
    request=c.parse(broker.recv(1024));g=self.ticket['phase_grants'][phase];self.assertEqual(request,{'operation_id':f.OP,'authorization_sha256':g['authorization_sha256'],'nonce':g['nonce']});fd=os.open(self.rootfile,os.O_RDONLY|os.O_NOFOLLOW);response={'format':'attestation-delivery-v2',**g}
    if self.responses:response.update(self.responses.pop(0))
    broker.sendmsg([c.canonical(response)],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))])
   except BaseException as e:self.errors.append(repr(e))
   finally:
    if fd is not None:os.close(fd)
    broker.close()
  t=threading.Thread(target=send);self.threads.append(t);t.start();return actor
 def session(self,ticket=None):
  raw=c.canonical(self.ticket if ticket is None else ticket);p=self.case.root/('ticket-'+str(len(list(self.case.root.glob('ticket-*'))))+'.json');p.write_bytes(raw);p.chmod(0o600);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
  try:return cs.WorkerSession(fd,c.sha(raw),self.case.b,self.case.schema,self.connect)
  finally:os.close(fd)
 def run_session(self,session=None):
  with contextlib.redirect_stdout(io.StringIO()):return (session or self.session()).run()
 def test_real_consumer_descriptor_phases_one_backup(self):
  result=self.run_session();self.assertEqual(result['sqlite_backup_calls'],1);self.assertEqual(result['distribution_count'],28);self.assertEqual(self.case.b._leases,{'preflight','postcapture'});self.assertEqual(result['authority_scope'],'capture_consumed_no_transport_authority');self.assertEqual(self.case.b.used['fds'],0);self.assertTrue(pathlib.Path(result['bundle_path']).is_dir())
 def test_source_service_pid_changed(self):
  self.source.return_value=4243
  with self.assertRaisesRegex(c.Reject,'source_service_pid_changed'):self.run_session()
  self.assertEqual(self.case.snapshots,0)
 def test_worker_identity_checked_before_consuming_descriptor(self):
  s=self.session();self.identity.side_effect=c.Reject('synthetic_caller_rejected')
  with self.assertRaisesRegex(c.Reject,'caller_rejected'):s.run()
  self.assertEqual(self.case.snapshots,0);self.assertEqual(len(self.threads),0)
 def test_source_invocation_rejected_before_descriptor(self):
  self.source.side_effect=c.Reject('source_invocation_changed')
  with self.assertRaisesRegex(c.Reject,'source_invocation_changed'):self.run_session()
  self.assertEqual(self.case.snapshots,0)
 def test_changed_attestation_rejected_before_backup(self):
  d=copy.deepcopy(self.doc);d['operation_id']='2'*32;self.rootfile.write_bytes(c.canonical(d))
  with self.assertRaises(c.Reject):self.run_session()
  self.assertEqual(self.case.snapshots,0)
 def test_wrong_phase_descriptor_rejected(self):
  self.responses=[{'phase':'postcapture'}]
  with self.assertRaisesRegex(c.Reject,'grant_substitution'):self.run_session()
  self.assertEqual(self.case.snapshots,0)
 def test_wrong_phase_nonce_rejected(self):
  self.responses=[{'nonce':'0'*64}]
  with self.assertRaisesRegex(c.Reject,'grant_substitution'):self.run_session()
 def test_changed_source_attestation_invocation(self):
  self.ticket['capture_preflight_receipt']['authorization_v2']['service_invocation_id']='0'*32
  with self.assertRaisesRegex(c.Reject,'source_attestation_mismatch'):self.run_session()
  self.assertEqual(self.case.snapshots,0)
 def test_capture_scope_cannot_be_transport(self):
  self.ticket['capture_preflight_receipt']['authorization_v2']['scope']='transport'
  with self.assertRaises(Exception):self.session()
  self.assertEqual(self.case.snapshots,0)
 def test_attestation_publication_is_not_capture(self):
  self.ticket['capture_preflight_receipt']['authorization_v2']['scope']='publish-attestation-only'
  with self.assertRaises(Exception):self.session()
 def test_transport_authority_forbidden(self):
  self.ticket['capture_preflight_receipt']['transport_authorized']=True
  with self.assertRaisesRegex(c.Reject,'capture_preflight_receipt'):self.session()
 def test_cross_operation_ticket(self):
  self.ticket['operation_id']='2'*32
  with self.assertRaisesRegex(c.Reject,'location_or_operation'):self.session()
 def test_deployment_root_substitution(self):
  self.ticket['deployment_root']=str(self.case.root)
  with self.assertRaisesRegex(c.Reject,'location_or_operation'):self.session()
 def test_stale_source_binding(self):
  self.ticket['capture_preflight_receipt']['authorization_v2']['source_binding_verified_at_utc']=(self.time-datetime.timedelta(seconds=61)).isoformat()
  with self.assertRaises(Exception):self.session()
 def test_expired_ticket(self):
  self.ticket['expires_at_utc']=(self.time-datetime.timedelta(seconds=1)).isoformat()
  with self.assertRaisesRegex(c.Reject,'expired'):self.session()
 def test_duplicate_phase_grant(self):
  self.ticket['phase_grants']['postcapture']['nonce']=self.ticket['phase_grants']['preflight']['nonce']
  with self.assertRaisesRegex(c.Reject,'phase_replay'):self.session()
 def test_phase_grant_cross_operation(self):
  self.ticket['phase_grants']['postcapture']['operation_id']='2'*32
  with self.assertRaisesRegex(c.Reject,'grant_binding'):self.session()
 def test_new_session_cannot_reset_budget(self):
  self.session()
  with self.assertRaisesRegex(c.Reject,'budget_reuse'):self.session()
 def test_single_session_cannot_run_twice(self):
  s=self.session();self.run_session(s)
  with self.assertRaisesRegex(c.Reject,'single_use'):s.run()
  self.assertEqual(self.case.snapshots,1)
 def test_output_symlink_rejected_before_backup(self):
  self.case.output.rmdir();self.case.output.symlink_to(self.case.root)
  with self.assertRaises(Exception):self.run_session()
  self.assertEqual(self.case.snapshots,0)
 def test_postcapture_verification_failure_retains_snapshot(self):
  original=self.case.helper.snapshot
  def changed(*a,**kw):
   result=original(*a,**kw);(self.case.repo/'requirements.txt').write_text('mutated');return result
  self.case.helper.snapshot=changed
  with self.assertRaises(Exception):self.run_session()
  self.assertEqual(self.case.snapshots,1);self.assertTrue(list(self.case.output.iterdir()));self.assertTrue(self.case.b.failed)
 def test_shared_metadata_exhaustion(self):
  self.case.b.charge('metadata',self.case.b.limits.metadata-1)
  with self.assertRaises(c.Reject):self.session()
 def test_ticket_mutation_after_validation(self):
  s=self.session();s.ticket['capture_authorization_sha256']='0'*64
  with self.assertRaisesRegex(c.Reject,'capture_ticket_digest'):s.run()
  self.assertEqual(self.case.snapshots,0)
 def test_caller_boolean_pid_rejected(self):
  self.ticket['caller']['pid']=True
  with self.assertRaisesRegex(c.Reject,'caller_number'):self.session()
 def test_forged_cgroup_rejected(self):
  self.ticket['caller']['cgroup']='/system.slice/unrelated.service'
  with self.assertRaisesRegex(c.Reject,'caller_binding'):self.session()
 def test_old_operation_clock_cannot_reset(self):
  self.ticket['budget_started_monotonic_ns']=time.monotonic_ns()-241*1000000000
  with self.assertRaisesRegex(c.Reject,'operation_start'):self.session()
 def test_future_operation_clock_rejected(self):
  self.ticket['budget_started_monotonic_ns']=time.monotonic_ns()+30*1000000000
  with self.assertRaisesRegex(c.Reject,'operation_start'):self.session()
 def test_worker_inherits_older_root_start(self):
  self.ticket['budget_started_monotonic_ns']=time.monotonic_ns()-10*1000000000;s=self.session()
  self.assertEqual(s.b.start,self.ticket['budget_started_monotonic_ns']/1000000000)
 def test_worker_cannot_take_root_metadata_reserve(self):
  self.case.b=f.OperationBudget(f.OP)
  with self.assertRaisesRegex(c.Reject,'budget_partition'):self.session()
 def test_partitioned_global_envelope(self):
  root=cs.root_budget(f.OP);worker=cs.worker_budget(f.OP)
  self.assertEqual(root.limits.metadata+worker.limits.metadata,512*1024*1024);self.assertEqual(root.limits.fds+worker.limits.fds,64);self.assertEqual(root.limits.content+worker.limits.content,2304*1024*1024);self.assertEqual(root.limits.content,256*1024*1024);self.assertEqual(worker.limits.content,2048*1024*1024)
 def test_received_descriptor_budget_failure_closes_without_refund(self):
  s=self.session();self.case.b.charge('fds',self.case.b.limits.fds-1)
  with self.assertRaises(c.Reject):s._receive('preflight')
  self.assertEqual(self.case.b.used['fds'],self.case.b.limits.fds-1)
 def test_schema_substitution(self):
  self.case.schema['properties']['deployment']['properties']['root']['const']='/unapproved'
  with self.assertRaisesRegex(c.Reject,'schema_binding'):self.session()
 def test_reduced_root_duration_inherited(self):
  self.ticket['budget_duration_ns']=120000000000;s=self.session();self.assertEqual(s.b.deadline_ns,self.ticket['budget_started_monotonic_ns']+120000000000)
 def test_oversized_root_duration_rejected(self):
  self.ticket['budget_duration_ns']=241000000000
  with self.assertRaisesRegex(c.Reject,'operation_duration'):self.session()
 def test_root_coordinator_not_available_to_actor(self):
  if os.geteuid()==0:self.skipTest('requires unprivileged actor')
  with self.assertRaisesRegex(c.Reject,'root_workflow_required'):cs.RootCoordinator(None)
if __name__=='__main__':unittest.main(verbosity=2)
