import array,copy,hashlib,importlib.util,json,os,pathlib,socket,stat,sys,tempfile,threading,unittest
from dataclasses import replace
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('attestation_core',P/'components/attestation_core.py');a=importlib.util.module_from_spec(spec);sys.modules[spec.name]=a;spec.loader.exec_module(a)
SCHEMA=json.loads((P/'components/attestation.schema.json').read_bytes());OP='1'*32

def row(name,raw=b'ok',mode='100644'):
 r={'path':name,'kind':'symlink' if mode=='120000' else 'file','git_mode':mode,'git_blob_oid':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),'sha256':a.sha(raw),'size_bytes':len(raw)}
 if mode=='120000':r.update(target_utf8=raw.decode(),target_policy='approved-external-data-leaf' if raw.startswith(b'/') else 'approved-internal-data-leaf')
 return r

def payload(rows=None):
 rows=rows or [row('source.py')];rows=sorted(rows,key=lambda r:r['path'].encode());h='a'*64
 ref={'commit':'a'*40,'tree_oid':'b'*40,'commit_object_sha256':h,'provenance_manifest_sha256':h,'record_table_sha256':a.sha(a.canonical(rows)),'record_count':len(rows),'expected_content_bytes':sum(r['size_bytes'] for r in rows)}
 release={'historical_manifest_sha256':h,'historical_archive_sha256':h,'members':[]}
 digest=a.sha(a.canonical({'reference':ref,'records':rows,'release_reference':release}))
 return {'format':'sysethic-deployment-attestation-v1','format_version':1,'purpose':'operation-bound-approved-reference-not-live-immutability','operation_id':OP,'created_at_utc':'2026-11-17T23:00:00.123456+00:00','authority':{'kind':'root-controlled-reference-approval','uid':0,'reference_approval_id':'synthetic-only','approved_reference_bundle_sha256':digest,'issuer_implementation_manifest_sha256':h},'deployment':{'hostname':'racknerd-f79a40a','root':'/opt/saaoe','source_database':{'path':'/opt/saaoe/data/saaoe.db','device':64770,'inode':572213,'uid':996,'gid':987,'mode':'0600'},'source_service_invocation_id':'2'*32},'reference':ref,'records':rows,'release_reference':release,'implementations':dict({k:h for k in ('recovery_helper_sha256','offhost_helper_sha256','transport_runner_sha256','qualification_producer_sha256','specification_generator_sha256','approved_workflow_manifest_sha256','trusted_interpreter_sha256')},trusted_interpreter_path='/usr/bin/python3.12'),'policy':{'profile_id':'sysethic-attestation-reader-limits-v1','approved_policy_sha256':h,'tracked_link_allowlist_sha256':h,'untracked_namespace_policy_sha256':h,'mount_policy_sha256':h}}

def validate(p,expected=None):
 raw=a.canonical(p);return a.validate(raw,SCHEMA,expected_digest=a.sha(raw),expected_operation=OP,approved_reference_digest=(expected or p)['authority']['approved_reference_bundle_sha256'],approved_policy_digest='a'*64)

class Schema(unittest.TestCase):
 def test_exact(self):self.assertEqual(validate(payload())['operation_id'],OP)
 def test_changed_commit(self):
  p=payload();old=copy.deepcopy(p);p['reference']['commit']='b'*40
  with self.assertRaises(a.Reject):validate(p,old)
 def test_changed_tree(self):
  p=payload();p['reference']['tree_oid']='c'*40
  with self.assertRaises(a.Reject):validate(p)
 def test_unknown_field(self):
  p=payload();p['extra']='x'
  with self.assertRaises(a.Reject):validate(p)
 def test_changed_order(self):
  p=payload([row('a'),row('b')]);p['records'].reverse()
  with self.assertRaises(a.Reject):validate(p)
 def test_duplicate_record(self):
  p=payload([row('a'),row('a')])
  with self.assertRaises(a.Reject):validate(p)
 def test_ancestor(self):
  with self.assertRaises(a.Reject):validate(payload([row('a'),row('a/b')]))
 def test_naive_timestamp(self):
  p=payload();p['created_at_utc']='2026-11-17T00:00:00'
  with self.assertRaises(a.Reject):validate(p)
 def test_wrong_operation(self):
  p=payload();p['operation_id']='2'*32
  with self.assertRaises(a.Reject):validate(p)
 def test_unsupported_git_mode(self):
  p=payload();p['records'][0]['git_mode']='160000'
  with self.assertRaises(a.Reject):validate(p)
 def test_link_binding(self):
  p=payload([row('leaf',b'lib','120000')]);self.assertEqual(validate(p)['records'][0]['target_utf8'],'lib');p['records'][0]['target_utf8']='other'
  with self.assertRaises(a.Reject):validate(p)
 def test_duplicate_json(self):
  with self.assertRaises(a.Reject):a.parse(b'{"a":1,"a":2}')
 def test_depth(self):
  with self.assertRaises(a.Reject):a.parse(b'['*17+b'0'+b']'*17)
 def test_size(self):
  with self.assertRaises(a.Reject):a.parse(b' '*(8*1024*1024+1))
 def test_nan(self):
  with self.assertRaises(a.Reject):a.parse(b'{"a":NaN}')
 def test_traversal(self):
  for n in ('../x','/x','a//b','a/./b','.git/config'):
   with self.assertRaises(a.Reject):a.path_parts(n)
 def test_integer_bound(self):
  with self.assertRaises(a.Reject):a.parse(b'18446744073709551616')

class Tree(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-attestation-impl-test-');self.root=pathlib.Path(self.tmp.name)/'repo';self.root.mkdir();(self.root/'a').write_bytes(b'ok');self.rows=[row('a')]
 def tearDown(self):self.tmp.cleanup()
 def verify(self,rows=None,**kw):return a.Verifier(str(self.root),rows or self.rows,link_policy={r['path']:r['target_utf8'] for r in rows or self.rows if r['kind']=='symlink'},**kw).verify()
 def test_exact(self):self.assertEqual(self.verify()['records'],1)
 def test_changed(self):
  (self.root/'a').write_bytes(b'bad')
  with self.assertRaises(a.Reject):self.verify()
 def test_missing(self):
  (self.root/'a').unlink()
  with self.assertRaises(a.Reject):self.verify()
 def test_link(self):
  os.symlink('/usr/bin/python3',self.root/'link');self.assertEqual(self.verify(self.rows+[row('link',b'/usr/bin/python3','120000')])['records'],2)
 def test_changed_link(self):
  os.symlink('bad',self.root/'link')
  with self.assertRaises(a.Reject):self.verify(self.rows+[row('link',b'lib','120000')])
 def test_untracked_link(self):
  os.symlink('lib',self.root/'lib64')
  with self.assertRaises(a.Reject):self.verify()
 def test_regular_substituted_by_link(self):
  (self.root/'a').unlink();os.symlink('/etc/passwd',self.root/'a')
  with self.assertRaises(a.Reject):self.verify()
 def test_untracked_fifo(self):
  os.mkfifo(self.root/'pipe')
  with self.assertRaises(a.Reject):self.verify()
 def test_mutate_between_passes(self):
  def h(phase,name):
   if phase=='pass_end' and name=='pass1':
    q=self.root/'a';q.write_bytes(b'ok');st=q.stat();os.utime(q,ns=(st.st_atime_ns,st.st_mtime_ns+1000000000))
  with self.assertRaises(a.Reject):self.verify(hook=h)
 def test_namespace_addition(self):
  def h(phase,name):
   if phase=='pass_end' and name=='pass1':(self.root/'late').write_bytes(b'late')
  with self.assertRaises(a.Reject):self.verify(hook=h)
 def test_directory_replace(self):
  (self.root/'d').mkdir();(self.root/'d'/'x').write_bytes(b'ok')
  def h(phase,name):
   if phase=='after_file' and name=='d/x':os.rename(self.root/'d',self.root/'old');(self.root/'d').mkdir()
  with self.assertRaises(a.Reject):self.verify(self.rows+[row('d/x')],hook=h)
 def test_midstream_mutation(self):
  (self.root/'a').write_bytes(b'x'*100000);rows=[row('a',b'x'*100000)];done=[]
  def h(phase,name):
   if phase=='file_chunk' and not done:done.append(1);(self.root/'a').write_bytes(b'y'*100000)
  with self.assertRaises(a.Reject):self.verify(rows,hook=h)
 def test_budget_poisoned(self):
  b=a.Budget(replace(a.Limits(),content=1));v=a.Verifier(str(self.root),self.rows,link_policy={},budget=b)
  with self.assertRaises(a.Reject):v.verify()
  with self.assertRaises(a.Reject):v.verify()
 def test_metadata_budget(self):
  with self.assertRaises(a.Reject):self.verify(budget=a.Budget(replace(a.Limits(),metadata=1)))
 def test_directory_budget(self):
  with self.assertRaises(a.Reject):self.verify(budget=a.Budget(replace(a.Limits(),directories=1)))
 def test_namespace_budget(self):
  with self.assertRaises(a.Reject):self.verify(budget=a.Budget(replace(a.Limits(),namespace=1)))
 def test_fd_budget(self):
  with self.assertRaises(a.Reject):self.verify(budget=a.Budget(replace(a.Limits(),fds=1)))
 def test_time_budget(self):
  with self.assertRaises(a.Reject):self.verify(budget=a.Budget(replace(a.Limits(),seconds=-1)))
 def test_large_stream(self):
  raw=b'x'*(17*1024*1024);(self.root/'a').write_bytes(raw);self.assertEqual(self.verify([row('a',raw)])['used']['content'],2*len(raw))
 def test_individual_bound(self):
  with (self.root/'a').open('wb') as f:f.truncate(32*1024*1024+1)
  with self.assertRaises(a.Reject):self.verify()
 def test_git_execution_impossible(self):
  (self.root/'.git').mkdir();(self.root/'.git'/'config').write_text('[core]\nfsmonitor = malicious\n')
  with patch('subprocess.Popen',side_effect=AssertionError('no subprocess')):self.verify()
 def test_exclusion_is_not_link_permission(self):
  os.symlink('lib',self.root/'venv')
  with self.assertRaises(a.Reject):self.verify(excluded_subtrees=['venv'])
 def test_mount_transition(self):
  b=a.Budget();original=b.mount;calls=[]
  def changed(fd):calls.append(fd);return original(fd)+(1 if len(calls)>1 else 0)
  b.mount=changed
  with self.assertRaises(a.Reject):self.verify(budget=b)
 def test_interrupted(self):
  def h(phase,name):raise InterruptedError('synthetic interrupt')
  with self.assertRaises(InterruptedError):self.verify(hook=h)

class Publication(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory(prefix='sysethic-attestation-publication-');os.chmod(self.tmp.name,0o700);self.d=os.open(self.tmp.name,a.D);self.kw={'uid':os.getuid(),'gid':os.getgid()};self.raw=a.canonical(payload())
 def tearDown(self):os.close(self.d);self.tmp.cleanup()
 def pub(self,**kw):return a.publish(self.d,OP,self.raw,**self.kw,**kw)
 def test_wrong_operation_publication(self):
  document=payload();document['operation_id']='2'*32
  with self.assertRaises(a.Reject):a.publish(self.d,OP,a.canonical(document),**self.kw)
 def test_publish(self):self.assertEqual(self.pub()['sha256'],a.sha(self.raw))
 def test_no_overwrite(self):
  self.pub()
  with self.assertRaises(OSError):self.pub()
 def test_uncertain_kept(self):
  def h(stage):
   if stage=='rename':raise InterruptedError('stop')
  with self.assertRaises(InterruptedError):self.pub(hook=h)
  self.assertTrue((pathlib.Path(self.tmp.name)/OP/'attestation.json').exists())
 def test_wrong_owner(self):
  with self.assertRaises(a.Reject):a.publish(self.d,OP,self.raw,uid=os.getuid()+1,gid=os.getgid())
 def test_wrong_mode(self):
  os.chmod(self.tmp.name,0o755)
  with self.assertRaises(a.Reject):self.pub()
 def test_symlink_stage(self):
  os.symlink('/tmp',pathlib.Path(self.tmp.name)/(OP+'.building'))
  with self.assertRaises(OSError):self.pub()
 def test_readwrite_fd_rejected(self):
  p=pathlib.Path(self.tmp.name)/'x';p.write_bytes(self.raw);os.chmod(p,0o600);fd=os.open(p,os.O_RDWR)
  try:
   with self.assertRaises(a.Reject):a.readonly_bytes(fd,a.Budget(),**self.kw)
  finally:os.close(fd)

class Descriptor(Publication):
 def run_transfer(self,*,deny_manager=False,bad_digest=False):
  self.pub();p=pathlib.Path(self.tmp.name)/OP/'attestation.json';fd=os.open(p,os.O_RDONLY);left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET);errors=[];g=a.Grant(OP,'f'*64 if bad_digest else a.sha(self.raw),'nonce',os.getuid(),os.getgid(),os.getpid(),'synthetic-manager-binding')
  delivery=a.Delivery(fd,self.d,g,manager_verifier=lambda peer,inv,pidfd:not deny_manager,**self.kw)
  def serve():
   try:delivery.send(left)
   except BaseException as e:errors.append(type(e).__name__)
   finally:left.close()
  t=threading.Thread(target=serve);t.start();got=None
  try:
   if deny_manager or bad_digest:
    with self.assertRaises((a.Reject,OSError)):a.receive(right,{'operation_id':OP,'sha256':g.digest,'nonce':'nonce'},expected_broker_uid=os.getuid(),**self.kw)
   else:
    got=a.receive(right,{'operation_id':OP,'sha256':g.digest,'nonce':'nonce'},expected_broker_uid=os.getuid(),**self.kw);self.assertEqual(os.pread(got,len(self.raw),0),self.raw)
  finally:
   if got is not None:os.close(got)
   right.close();t.join(6);os.close(fd)
  self.assertFalse(t.is_alive());return errors
 def test_delivery(self):self.assertEqual(self.run_transfer(),[])
 def test_manager_rejected(self):self.assertTrue(self.run_transfer(deny_manager=True))
 def test_digest_rejected(self):self.assertTrue(self.run_transfer(bad_digest=True))

if __name__=='__main__':unittest.main(verbosity=2)
