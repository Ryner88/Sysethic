"""One disposable real root-to-UID996 session. PID1/source provenance is modeled.
Uses real root-owned files, kernel peer credentials, pidfd, SCM_RIGHTS, durable
Workflow claims, two Consumer phases and one synthetic SQLite backup. No units.
"""
import pathlib,sys,os,socket,stat,array,json,select,signal,unittest,contextlib,io
from unittest.mock import patch
P=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(P/'components'),str(P/'tests')]
import test_capture_session as f
cs=f.cs;ai=f.ai;c=f.c
class RootSession(unittest.TestCase):
 def test_real_root_actor_session(self):
  self.assertEqual((os.geteuid(),os.getegid()),(0,0));fx=f.SessionTests('test_real_consumer_descriptor_phases_one_backup');fx.setUp();x=fx.case;listener=connection=store=coordinator=None;pid=None;readfd=writefd=None
  try:
   x.root.chmod(0o755)
   for base in [x.repo,x.output.parent,x.root/'data']:
    os.chown(base,996,987)
    for q in base.rglob('*'):os.chown(q,996,987,follow_symlinks=False)
   for key,value in [('uid',996),('gid',987)]:x.schema['properties']['deployment']['properties']['source_database']['properties'][key]['const']=value;fx.doc['deployment']['source_database'][key]=value
   fx.raw=c.canonical(fx.doc);fx.rootfile.write_bytes(fx.raw);fx.rootfile.chmod(0o600)
   profile=lambda q:(q.stat().st_dev,q.stat().st_ino,q.stat().st_uid,q.stat().st_gid,q.stat().st_mode&0o7777)
   f.f.location.APPROVED_LOCATION=f.f.location.Location(str(x.repo),*profile(x.repo),tuple(profile(q) for q in reversed(x.repo.parents)));cs.ACTOR=(996,987)
   authority=x.root/'authority';authority.mkdir(mode=0o700);network=x.root/'network';network.mkdir(mode=0o750);network.chmod(0o750);os.chown(network,0,987);address=str(network/'broker.sock')
   listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);listener.settimeout(30);listener.bind(address);os.chown(address,0,987);os.chmod(address,0o660);listener.listen(2);readfd,writefd=os.pipe();pid=os.fork()
   if pid==0:
    try:
     listener.close();os.close(readfd);os.setgroups([]);os.setgid(987);os.setuid(996);c.readonly_bytes=x.real_readonly
     initial=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);initial.settimeout(30);initial.connect(address);peer=initial.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12);self.assertEqual(__import__('struct').unpack('3i',peer)[1:],(0,0))
     raw,anc,flags,_=initial.recvmsg(1024,socket.CMSG_SPACE(4),socket.MSG_CMSG_CLOEXEC);assert not flags& (socket.MSG_TRUNC|socket.MSG_CTRUNC) and len(anc)==1
     level,kind,data=anc[0];assert (level,kind)==(socket.SOL_SOCKET,socket.SCM_RIGHTS);fds=array.array('i');fds.frombytes(data);assert len(fds)==1;fd=fds[0];frame=c.parse(raw);assert frame['format']=='synthetic-root-capture-ticket'
     try:
      denied=False
      try:z=os.open(x.root/'ticket.json',os.O_WRONLY);os.close(z)
      except PermissionError:denied=True
      assert denied
      def connect(phase):
       if phase=='preflight':return initial
       q=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);q.settimeout(30);q.connect(address);return q
      session=cs.WorkerSession(fd,frame['digest'],cs.worker_budget(f.f.OP),x.schema,connect)
     finally:os.close(fd)
     with contextlib.redirect_stdout(io.StringIO()):result=session.run()
     record={'status':'ROOT_ACTOR_CAPTURE_SESSION_PASS','uid':os.geteuid(),'gid':os.getegid(),'root_ticket_write_denied':denied,'sqlite_backup_calls':result['sqlite_backup_calls'],'source_uid':result['source_open_inode']['uid'],'distribution_count':result['distribution_count'],'phases':sorted(session.b._leases),'fds_remaining':session.b.used['fds'],'systemd_provenance_tested':False,'production_operations':0};os.write(writefd,json.dumps(record).encode());os.close(writefd);os._exit(0)
    except BaseException as error:
     os.write(writefd,json.dumps({'status':'ROOT_ACTOR_CAPTURE_SESSION_FAILED','error_type':type(error).__name__,'reason':str(error)}).encode());os._exit(1)
   os.close(writefd);writefd=None;connection,_=listener.accept();peer=__import__('struct').unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));self.assertEqual(peer,(pid,996,987));start=int(pathlib.Path('/proc/'+str(pid)+'/stat').read_bytes().rpartition(b') ')[2].split()[19])
   caller=copy_caller=dict(fx.ticket['caller'],pid=pid,start_ticks=start)
   budget=cs.root_budget(f.f.OP)
   def fixture_root(instance):
    parent=instance.b.open(str(x.root),c.D);fd=instance.b.open('authority',c.D,dir_fd=parent);return [(None,None,parent,instance.b.sig(parent)),(parent,'authority',fd,instance.b.sig(fd))]
   def kernel_peer(manager,observed,expected,pidfd):
    self.assertEqual(observed,(expected['pid'],expected['uid'],expected['gid']));self.assertEqual(observed,(pid,996,987));info=pathlib.Path('/proc/self/fdinfo/'+str(pidfd)).read_text();self.assertIn('Pid:\t'+str(pid),info);return True
   with patch.object(ai.FixedStore,'_open_installation_root',fixture_root),patch.object(cs.Manager,'verify',kernel_peer):
    store=ai.FixedStore(budget);workflow=ai.Workflow(store,x.schema)
    def auth(scope,nonce,capture=None):
     t=fx.ticket;doc={'format':'sysethic-attestation-authorization-v1','operation_id':f.f.OP,'scope':scope,'issued_at_utc':t['issued_at_utc'],'expires_at_utc':t['expires_at_utc'],'attestation_sha256':c.sha(fx.raw),'reference_sha256':t['reference_sha256'],'policy_sha256':t['policy_sha256'],'nonce':nonce,'caller':caller,'capture_authorization':capture};raw=c.canonical(doc);target=authority/(f.f.OP+'.'+scope+'.authorization.json');target.write_bytes(raw);target.chmod(0o600);return c.sha(raw)
    pub=auth('publish-attestation-only','a'*64);workflow.publish(f.f.OP,pub,fx.raw);cap=auth('capture-with-existing-attestation-only','b'*64,fx.ticket['capture_preflight_receipt']['authorization_v2']);grants={phase:auth('deliver-'+phase+'-only',str(n+1)*64) for n,phase in enumerate(('preflight','postcapture'))}
    coordinator=cs.RootCoordinator(workflow);raw=coordinator.prepare(connection,cap,grants);ticket=x.root/'ticket.json';ticket.write_bytes(raw);ticket.chmod(0o600);fd=os.open(ticket,os.O_RDONLY|os.O_NOFOLLOW)
    try:connection.sendmsg([c.canonical({'format':'synthetic-root-capture-ticket','digest':c.sha(raw)})],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))])
    finally:os.close(fd)
    coordinator.deliver(connection,'preflight');connection.close();connection,_=listener.accept();coordinator.deliver(connection,'postcapture');connection.close();connection=None
    poll=select.poll();poll.register(readfd,select.POLLIN|select.POLLHUP);self.assertTrue(poll.poll(30000),'actor timeout');record=json.loads(os.read(readfd,16384));_,status=os.waitpid(pid,0);pid=None;self.assertEqual(status,0,record);self.assertEqual(record['status'],'ROOT_ACTOR_CAPTURE_SESSION_PASS');self.assertEqual(record['phases'],['postcapture','preflight']);self.assertEqual(record['sqlite_backup_calls'],1);self.assertEqual(record['distribution_count'],28);self.assertEqual(record['fds_remaining'],0);self.assertTrue(record['root_ticket_write_denied']);self.assertEqual(len(list(authority.glob('*.consumed.json'))),4)
   print(json.dumps(record))
  finally:
   if coordinator is not None:coordinator.close()
   if store is not None:store.close()
   for sock in (listener,connection):
    if sock is not None:sock.close()
   for fd in (readfd,writefd):
    if fd is not None:os.close(fd)
   if pid is not None:
    try:os.kill(pid,signal.SIGKILL)
    except ProcessLookupError:pass
    os.waitpid(pid,0)
   fx.doCleanups()
if __name__=='__main__':unittest.main(verbosity=2)
