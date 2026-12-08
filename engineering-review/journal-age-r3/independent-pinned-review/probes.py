import pathlib,sys,os,json,tempfile,importlib.util
from unittest.mock import patch
R=pathlib.Path(__file__).resolve().parent;candidate=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(candidate/'components'))
import completion_journal as j,workflow_common as w
from operation_budget import OperationBudget
out=[]
for kind in ('valid','marker_replaced','fsync_unavailable'):
 with tempfile.TemporaryDirectory(dir=R/'tmp',prefix='reviewer-journal-') as tmp:
  root=pathlib.Path(tmp);root.chmod(0o700);op='d'*32;validate=j.d.validate
  with patch.object(w,'DISPATCH_ROOT',root),patch.object(j,'ROOT_UID',os.geteuid()),patch.object(j,'ROOT_GID',os.getegid()),patch.object(j.d,'AUTH_UID',os.geteuid()),patch.object(j.d,'AUTH_GID',os.getegid()),patch.object(j.d,'validate',side_effect=lambda fd,uid,gid,mode:validate(fd,os.geteuid(),os.getegid(),mode)):
   obj=j.Journal(op,OperationBudget(op))
   try:
    report={'status':'QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED','operation_id':op,'transport_execution_authorized':False}
    for step in j.STEPS:obj.advance(step,report if step=='COMPLETE' else {})
    final=obj.publish_complete(report)
    if kind=='marker_replaced':(root/op/'complete.json').write_text('{}\n')
    def observe():
     try:return {'accepted':j.verify_complete(root/op,final),'exception':None}
     except Exception as e:return {'accepted':False,'exception':type(e).__name__,'reason':str(e)}
    if kind=='fsync_unavailable':
     with patch.object(j.os,'fsync',side_effect=OSError('independent reviewer injected sync unavailable')):row=observe()
    else:row=observe()
    out.append({'case':kind,**row})
   finally:obj.close()
print(json.dumps({'candidate':str(candidate),'fixture_policy':'root UID/GID mapped only to current fixture owner; not actual privilege transitions','results':out},indent=2))
assert out[0]['accepted'] is True
expected='candidate-attempt-guard-r2' in str(candidate)
assert all(row['accepted']==expected for row in out[1:]),out
