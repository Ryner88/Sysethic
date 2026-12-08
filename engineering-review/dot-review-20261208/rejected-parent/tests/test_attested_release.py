import pathlib,sys,tempfile,unittest,hashlib,json,os,sqlite3,copy,io,contextlib
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components')]
import attestation_core as c,attested_release as ar,capture_adapter as adapter, deployment_identity as location
from operation_budget import OperationBudget
SCHEMA=json.loads((P/'components/attestation.schema.json').read_bytes());OP='1'*32;COMMIT='a'*40
HELPER=(P/'test-fixtures'/'saaoe_recovery.py')
def row(name,raw,mode='100644'):
 d={'path':name,'kind':'file','git_mode':mode,'git_blob_oid':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),'sha256':c.sha(raw),'size_bytes':len(raw)}
 return d
class ReleaseTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-attested-release-fixture-');self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name);self.repo=self.root/'repo';self.repo.mkdir(mode=0o700);self.output=self.root/'capture';self.output.mkdir(mode=0o700);(self.root/'data').mkdir(mode=0o700);self.db=self.root/'data/source.db'
  source=self.root/'recovery.py';source.write_bytes(HELPER.read_bytes());source.chmod(0o600);self.helper=adapter.load_helper(source,adapter.RECOVERY_SHA,uid=os.geteuid(),gid=os.getegid());self.helper_source_sha=hashlib.sha256(source.read_bytes()).hexdigest();self.snapshots=0;original=self.helper.snapshot
  def snapshot(*args,**kwargs):self.snapshots+=1;return original(*args,**kwargs)
  self.helper.snapshot=snapshot
  with sqlite3.connect(self.db) as conn:
   for name in self.helper.REQUIRED_TABLES:conn.execute('CREATE TABLE '+name+' (id INTEGER PRIMARY KEY)')
  conn.close();self.db.chmod(0o600)
  self.rows=[]
  for name in sorted(self.helper.RELEASE_PATHS):
   raw=b'fixture:'+name.encode()+b'\n'
   if name=='web/saaoe_api.py':raw=b"SAAOE_VERSION='synthetic-version'\n"
   q=self.repo/name;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(raw);q.chmod(0o600);self.rows.append(row(name,raw))
  self.members=[{'path':r['path'],'sha256':r['sha256'],'size_bytes':r['size_bytes']} for r in self.rows]
  self.schema=copy.deepcopy(SCHEMA);self.schema['properties']['deployment']['properties']['root']['const']=str(self.repo);dbschema=self.schema['properties']['deployment']['properties']['source_database']['properties'];dbschema['path']['const']=str(self.db);dbschema['uid']['const']=os.geteuid();dbschema['gid']['const']=os.getegid()
  profile=lambda q:(q.stat().st_dev,q.stat().st_ino,q.stat().st_uid,q.stat().st_gid,q.stat().st_mode&0o7777)
  s=profile(self.repo);parents=tuple(profile(q) for q in reversed(self.repo.parents));self.enterContext(patch.object(location,'APPROVED_LOCATION',location.Location(str(self.repo),*s,parents)));self.enterContext(patch.object(ar,'APPROVED_COMMIT',COMMIT))
  self.fd=None;self.permitted=True;self.phases=[];self.b=OperationBudget(OP)
  original_reader=c.readonly_bytes;self.real_readonly=original_reader
  def modeled_root_reader(fd,budget,**kwargs):
   # Nonprivileged ownership model only. Production constructor always requests root.
   self.assertEqual(kwargs,{'uid':0,'gid':0});return original_reader(fd,budget,uid=os.geteuid(),gid=os.getegid())
  self.enterContext(patch.object(c,'readonly_bytes',side_effect=modeled_root_reader))
  expected=json.loads((P/'test-fixtures'/'approved-application-inventory.json').read_bytes())['versions'];self.inventory={'versions':expected,'packages_sha256':'8'*64,'metadata_sha256':'7'*64,'distribution_count':28}
 def document(self):
  h='b'*64;rows=sorted(self.rows,key=lambda r:r['path'].encode());ref={'commit':COMMIT,'tree_oid':'c'*40,'commit_object_sha256':h,'provenance_manifest_sha256':h,'record_table_sha256':c.sha(c.canonical(rows)),'record_count':len(rows),'expected_content_bytes':sum(r['size_bytes'] for r in rows)};release={'historical_manifest_sha256':h,'historical_archive_sha256':h,'members':self.members};digest=c.sha(c.canonical({'reference':ref,'records':rows,'release_reference':release}))
  return {'format':'sysethic-deployment-attestation-v1','format_version':1,'purpose':'operation-bound-approved-reference-not-live-immutability','operation_id':OP,'created_at_utc':'2026-12-03T00:00:00+00:00','authority':{'kind':'root-controlled-reference-approval','uid':0,'reference_approval_id':'synthetic-only','approved_reference_bundle_sha256':digest,'issuer_implementation_manifest_sha256':h},'deployment':{'hostname':'racknerd-f79a40a','root':str(self.repo),'source_database':{'path':str(self.db),'device':self.db.stat().st_dev,'inode':self.db.stat().st_ino,'uid':os.geteuid(),'gid':os.getegid(),'mode':'0600'},'source_service_invocation_id':'d'*32},'reference':ref,'records':rows,'release_reference':release,'implementations':dict({k:h for k in ('recovery_helper_sha256','offhost_helper_sha256','transport_runner_sha256','qualification_producer_sha256','specification_generator_sha256','approved_workflow_manifest_sha256','trusted_interpreter_sha256')},trusted_interpreter_path='/usr/bin/python3.12'),'policy':{'profile_id':'sysethic-attestation-reader-limits-v1','approved_policy_sha256':h,'tracked_link_allowlist_sha256':h,'untracked_namespace_policy_sha256':h,'mount_policy_sha256':h}}
 def view(self,doc=None,anchors_change=None):
  doc=doc or self.document();raw=c.canonical(doc);anchors={'operation_id':OP,'attestation_sha256':c.sha(raw),'reference_sha256':doc['authority']['approved_reference_bundle_sha256'],'policy_sha256':doc['policy']['approved_policy_sha256'],'capture_authorization_sha256':'e'*64};anchors.update(anchors_change or {})
  q=self.root/('attestation-'+str(len(list(self.root.glob('attestation-*'))))+'.json');q.write_bytes(raw);q.chmod(0o600);fd=os.open(q,os.O_RDONLY|os.O_NOFOLLOW);self.addCleanup(os.close,fd)
  def authorize(phase,expected):
   self.phases.append(phase)
   if not self.permitted:return False
   with self.b.session(phase):result=c.Verifier(str(self.repo),doc['records'],link_policy={r['path']:r['target_utf8'] for r in doc['records'] if r['kind']=='symlink'},budget=self.b,expected_location=location.APPROVED_LOCATION).verify()
   return {'binding':dict(expected),'verification':result,'budget':self.b}
  return ar.AttestedRelease(fd,self.schema,anchors=anchors,budget=self.b,release_paths=self.helper.RELEASE_PATHS,authorize_phase=authorize)
 def capture(self,view=None):
  view=view or self.view()
  with contextlib.redirect_stdout(io.StringIO()):return adapter.capture_with_attested_view(self.db,self.repo,self.output,helper=self.helper,inventory_snapshot=lambda:copy.deepcopy(self.inventory),view=view)
 def test_pinned_helper_one_real_sqlite_backup(self):
  result=self.capture();self.assertEqual(self.snapshots,1);self.assertEqual(self.phases,['preflight','postcapture']);m=json.loads((pathlib.Path(result['bundle_path'])/'manifest.json').read_bytes());self.assertEqual(m['versions'],self.inventory['versions']);self.assertEqual(len(m['release_files']),36);self.assertEqual(result['git_subprocesses'],0);self.assertEqual(result['distribution_count'],28)
 def test_git_metadata_not_read_or_executed(self):
  g=self.repo/'.git';g.mkdir();(g/'config').write_text('[core]\nfsmonitor=/DO/NOT/EXECUTE\n');(g/'objects').symlink_to('/DO/NOT/FOLLOW');result=self.capture();self.assertEqual(result['git_subprocesses'],0)
 def test_unknown_git_command_rejected(self):
  view=self.view()
  with self.assertRaises(c.Reject):view.run(['config','--get','core.fsmonitor'])
 def test_phase_authorization_before_snapshot(self):
  self.permitted=False
  with self.assertRaisesRegex(c.Reject,'phase_authorization'):self.capture()
  self.assertEqual(self.snapshots,0);self.assertEqual(list(self.output.iterdir()),[])
 def test_operation_mismatch(self):
  with self.assertRaisesRegex(c.Reject,'operation_mismatch'):self.view(anchors_change={'operation_id':'2'*32})
 def test_attestation_substitution(self):
  with self.assertRaisesRegex(c.Reject,'attestation_digest'):self.view(anchors_change={'attestation_sha256':'0'*64})
 def test_reference_substitution(self):
  with self.assertRaisesRegex(c.Reject,'reference_authority'):self.view(anchors_change={'reference_sha256':'0'*64})
 def test_mutated_tracked_file_stops_before_snapshot(self):
  view=self.view();(self.repo/'requirements.txt').write_text('modified')
  with self.assertRaises(c.Reject):self.capture(view)
  self.assertEqual(self.snapshots,0)
 def test_unknown_blob_not_read(self):
  view=self.view();view.run(['rev-parse','HEAD']);view.run(['status','--porcelain','--untracked-files=no']);view.run(['ls-tree','-rz',COMMIT])
  with self.assertRaisesRegex(c.Reject,'blob_not_authorized'):view.run(['cat-file','blob','0'*40])
 def test_out_of_order_blob(self):
  view=self.view()
  with self.assertRaisesRegex(c.Reject,'command_or_order'):view.run(['cat-file','blob',self.rows[0]['git_blob_oid']])
 def test_callback_cannot_change_scope(self):
  view=self.view();original=view.authorize
  def wrong_scope(phase,e):
   proof=original(phase,e);proof['binding']['scope']='transport';return proof
  view.authorize=wrong_scope
  with self.assertRaisesRegex(c.Reject,'phase_authorization'):self.capture(view)
  self.assertEqual(self.snapshots,0)
 def test_state_is_poisoned_after_failure(self):
  view=self.view()
  with self.assertRaises(c.Reject):view.run(['not-allowed'])
  with self.assertRaises(c.Reject):view.run(['rev-parse','HEAD'])
 def test_release_reference_cannot_omit_member(self):
  doc=self.document();doc['release_reference']['members'].pop();doc['authority']['approved_reference_bundle_sha256']=c.sha(c.canonical({'reference':doc['reference'],'records':doc['records'],'release_reference':doc['release_reference']}))
  with self.assertRaisesRegex(c.Reject,'release_reference_exact'):self.view(doc)
 def test_symlink_record_cannot_replace_release_file(self):
  q=self.repo/'requirements.txt';q.unlink();q.symlink_to('/etc/passwd')
  with self.assertRaises(c.Reject):self.capture()
  self.assertEqual(self.snapshots,0)
 def test_shared_budget_not_reset(self):
  self.b.charge('metadata',self.b.limits.metadata-1)
  with self.assertRaises(c.Reject):self.view()
 def test_root_owned_descriptor_is_required_by_api(self):
  # Undo the ownership model for this assertion; atlas-owned FD must be refused.
  self.doCleanups() if False else None
  tree=__import__('ast').parse((P/'components/attested_release.py').read_text());init=next(n for n in __import__('ast').walk(tree) if isinstance(n,__import__('ast').FunctionDef) and n.name=='__init__');calls=[n for n in __import__('ast').walk(init) if isinstance(n,__import__('ast').Call) and __import__('ast').unparse(n.func)=='c.readonly_bytes'];self.assertEqual(len(calls),1);self.assertEqual({k.arg:__import__('ast').literal_eval(k.value) for k in calls[0].keywords},{'uid':0,'gid':0})
 def test_missing_verifier_receipt_rejected(self):
  view=self.view();view.authorize=lambda phase,e:dict(e)
  with self.assertRaisesRegex(c.Reject,'phase_authorization'):self.capture(view)
  self.assertEqual(self.snapshots,0)
 def test_new_budget_cannot_substitute(self):
  view=self.view();original=view.authorize
  def substituted(phase,e):
   proof=original(phase,e);proof['budget']=OperationBudget(OP);return proof
  view.authorize=substituted
  with self.assertRaisesRegex(c.Reject,'phase_authorization'):self.capture(view)
 def test_new_context_cannot_reset_budget(self):
  self.view()
  with self.assertRaisesRegex(c.Reject,'budget_reuse'):self.view()
 def test_old_verification_cannot_be_reused_for_postcapture(self):
  view=self.view();original=view.authorize;cache={}
  def replay(phase,e):
   if not cache:cache.update(original(phase,e));return cache
   return {'binding':e,'budget':self.b,'verification':cache['verification']}
  view.authorize=replay
  with self.assertRaises(c.Reject):self.capture(view)
  self.assertEqual(self.snapshots,1)
 def test_snapshot_failure_retains_pending_evidence(self):
  original=self.helper.snapshot
  def failure(*a,**k):original(*a,**k);raise RuntimeError('SYNTHETIC_FAILURE_AFTER_BACKUP')
  self.helper.snapshot=failure
  with self.assertRaisesRegex(RuntimeError,'SYNTHETIC_FAILURE_AFTER_BACKUP'):self.capture()
  entries=list(self.output.iterdir());self.assertEqual(len(entries),1);self.assertTrue(entries[0].name.startswith('.pending-'));self.assertTrue((entries[0]/'database.sqlite3').is_file());self.assertEqual(self.snapshots,1)
 def test_post_snapshot_mutation_retains_single_snapshot(self):
  original=self.helper.snapshot
  def changed(*a,**k):original(*a,**k);(self.repo/'requirements.txt').write_bytes(b'CHANGED')
  self.helper.snapshot=changed
  with self.assertRaises(c.Reject):self.capture()
  entries=list(self.output.iterdir());self.assertEqual(len(entries),1);self.assertTrue(entries[0].name.startswith('.pending-'));self.assertEqual(self.snapshots,1)
 def test_helper_modules_restored_after_failure(self):
  original=self.helper.subprocess;shutil=self.helper.shutil;self.permitted=False
  with self.assertRaises(c.Reject):self.capture()
  self.assertIs(self.helper.subprocess,original);self.assertIs(self.helper.shutil,shutil)
 def test_any_real_subprocess_forbidden(self):
  import subprocess
  with patch.object(subprocess,'Popen',side_effect=AssertionError('NO_PROCESS_ALLOWED')):self.capture()
 def test_borrowed_attestation_not_a_raw_string(self):
  with self.assertRaises((TypeError,OSError)):ar.AttestedRelease(b'not a descriptor',self.schema,anchors={'operation_id':OP,'attestation_sha256':'a'*64,'reference_sha256':'a'*64,'policy_sha256':'a'*64,'capture_authorization_sha256':'a'*64},budget=self.b,release_paths=self.helper.RELEASE_PATHS,authorize_phase=lambda *a:None)
 def test_current_uid_descriptor_does_not_imply_root(self):
  if os.geteuid()==0:self.skipTest('Root fixture cannot model non-root ownership without deliberate chown; real delivery remains separate.')
  with patch.object(c,'readonly_bytes',self.real_readonly):
   with self.assertRaisesRegex(c.Reject,'authority_file'):self.view()
 def test_stale_phase_verification_rejected(self):
  view=self.view();original=view.authorize
  def stale(phase,e):
   proof=original(phase,e);proof['verification']['observed_since_monotonic']-=61;return proof
  view.authorize=stale
  with self.assertRaisesRegex(c.Reject,'verification_stale'):self.capture(view)
  self.assertEqual(self.snapshots,0)
 def test_incomplete_reference_receipt_rejected(self):
  view=self.view();original=view.authorize
  def incomplete(phase,e):
   proof=original(phase,e);proof['verification']['records']-=1;return proof
  view.authorize=incomplete
  with self.assertRaisesRegex(c.Reject,'complete_reference'):self.capture(view)
 def test_file_above_old_16_mib_limit_streams(self):
  raw=b'x'*(17*1024*1024);(self.repo/'large.bin').write_bytes(raw);self.rows.append(row('large.bin',raw));result=self.capture();self.assertEqual(result['deployment_records'],37);self.assertEqual(self.snapshots,1)
 def test_real_8191_path_shape_synthetic_data(self):
  reference=(P/'test-fixtures'/'offline-object-reference.json');raw=reference.read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),'fabf9805676c6f8992a5a375a5c84f9ec5c262d9433f7fdcb74fa0d15968a9ea');records=json.loads(raw)['records'];seen={r['path'] for r in self.rows};targets={'src/venv/bin/python':'python3','src/venv/bin/python3':'/usr/bin/python3','src/venv/bin/python3.12':'python3','src/venv/lib64':'lib'}
  for item in records:
   name=item['path']
   if name in seen:continue
   q=self.repo/name;q.parent.mkdir(parents=True,exist_ok=True)
   if item['mode']=='120000':
    data=targets[name].encode();q.symlink_to(targets[name]);r=row(name,data,'120000');r.update(kind='symlink',target_utf8=targets[name],target_policy='approved-external-data-leaf' if data.startswith(b'/') else 'approved-internal-data-leaf')
   else:data=('synthetic:'+name).encode();q.write_bytes(data);q.chmod(0o700 if item['mode']=='100755' else 0o600);r=row(name,data,item['mode'])
   self.rows.append(r)
  self.assertEqual(len(self.rows),8191);result=self.capture();self.assertEqual(result['deployment_records'],8191);self.assertEqual(self.snapshots,1);self.assertEqual(self.phases,['preflight','postcapture'])
 def test_wrong_source_path_rejected_before_snapshot(self):
  view=self.view()
  with self.assertRaisesRegex(adapter.inventory.InventoryError,'source_database_path'):adapter.capture_with_attested_view(self.root/'other.db',self.repo,self.output,helper=self.helper,inventory_snapshot=lambda:self.inventory,view=view)
  self.assertEqual(self.snapshots,0)
 def test_native_connection_witness_matches_source(self):
  result=self.capture();self.assertEqual(result['source_open_inode']['inode'],self.db.stat().st_ino);self.assertEqual(result['sqlite_backup_calls'],1)
 def test_preexisting_source_fd_is_not_a_connection_proof(self):
  view=self.view();fd=os.open(self.db,os.O_RDONLY)
  try:
   with self.assertRaisesRegex(adapter.inventory.InventoryError,'preexisting_source_connection'):self.capture(view)
   self.assertEqual(getattr(view,'sqlite_backup_calls',0),0)
  finally:os.close(fd)
 def test_source_path_aba_cannot_fake_native_connection(self):
  view=self.view();expected_inode=self.db.stat().st_ino;bad=self.root/'bad.db';self.helper.shutil.copyfile(self.db,bad);bad.chmod(0o600);real_connect=sqlite3.connect;target=self.db.as_uri()+'?mode=ro';swapped=[]
  def connect(path,*args,**kwargs):
   if path==target and not swapped:
    swapped.append(True);self.db.rename(self.root/'source-retained.db');bad.rename(self.db)
    try:return real_connect(path,*args,**kwargs)
    finally:self.db.rename(self.root/'wrong-connection-evidence.db');(self.root/'source-retained.db').rename(self.db)
   return real_connect(path,*args,**kwargs)
  with patch.object(sqlite3,'connect',side_effect=connect):
   with self.assertRaisesRegex(adapter.inventory.InventoryError,'source_native_open_inode_mismatch'):self.capture(view)
  self.assertEqual(self.db.stat().st_ino,expected_inode);self.assertEqual(getattr(view,'sqlite_backup_calls',0),0)
 def test_helper_failure_poisons_budget(self):
  original=self.helper.snapshot
  def failure(*a,**kw):original(*a,**kw);raise RuntimeError('SYNTHETIC_POST_BACKUP_FAILURE')
  self.helper.snapshot=failure
  with self.assertRaises(RuntimeError):self.capture()
  with self.assertRaises(c.Reject):self.b.check()
if __name__=='__main__':unittest.main(verbosity=2)
