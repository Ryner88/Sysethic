import pathlib,sys,tempfile,os,json
from unittest.mock import patch
R=pathlib.Path(__file__).resolve().parent;sys.path.insert(0,str(R/'copy/components'))
import root_attempts as r,workflow_common as w,privileged_dispatcher as d,capture_session as cs
checks=[]
def yes(name,value):assert value,name;checks.append(name)
def reject(name,call,reason):
 try:call()
 except Exception as e:yes(name,reason in str(e));return
 raise AssertionError(name+' accepted')
with tempfile.TemporaryDirectory(dir=R/'tmp',prefix='independent-attempt-') as tmp:
 root=pathlib.Path(tmp)/'private';root.mkdir(mode=0o700);op='e'*32;occupied=root/('fresh-transport-'+op)
 with patch.object(w,'ATTEMPTS',root),patch.object(r,'ROOT_UID',os.geteuid()),patch.object(r,'ROOT_GID',os.getegid()):
  budget=cs.root_budget(op);guard=r.Guard(op,budget,'1'*64,'2'*64,lambda:True);guard.check('controller-start')
  class Backend:
   def attempt(self,phase):return guard.check(phase,actor=True)
  protocol=d.Protocol(Backend(),captured=True)
  reject('actor before preflight',lambda:protocol.handle({'method':'ATTEMPT','args':['before-draft']}),'attempt_rpc_not_authorized')
  protocol.handle({'method':'PREFLIGHT','args':[]})
  reject('caller path forbidden',lambda:protocol.handle({'method':'ATTEMPT','args':['before-draft','/tmp/arbitrary']}),'rpc_method_or_arity')
  reject('forged actor observations absent',guard.actor_observed,'attempt_actor_observations_missing')
  receipt=protocol.handle({'method':'ATTEMPT','args':['before-draft']})
  yes('receipt binds operation auth capture phase authority',receipt=={'format':'sysethic-root-attempt-observation-v1','operation_id':op,'attempt_directory':str(occupied),'phase':'before-draft','authorization_sha256':'1'*64,'capture_evidence_sha256':'2'*64,'transport_authorized':False})
  reject('replayed phase',lambda:protocol.handle({'method':'ATTEMPT','args':['before-draft']}),'attempt_observation_order')
  occupied.symlink_to(root/'missing')
  reject('late symlink occupied',lambda:protocol.handle({'method':'ATTEMPT','args':['before-publication']}),'attempt_path_occupied');occupied.unlink()
  protocol.handle({'method':'ATTEMPT','args':['before-publication']});guard.actor_observed()
  for phase in ('before-seal','after-adoption','completion'):guard.check(phase)
  yes('no transport attempt allocated',list(root.iterdir())==[]);yes('no descriptor leaks',budget.used['fds']==0)
  reject('legacy RPC',lambda:d.Protocol(Backend()).handle({'method':'ATTEMPT','args':['before-draft']}),'attempt_rpc_not_authorized')
print(json.dumps({'identity':'independent reviewer authored probe','fixture_policy':'UID/GID root constants mapped to atlas in synthetic fixture only; not an actual root or UID996 privilege test','passed_assertions':len(checks),'checks':checks},indent=2))
