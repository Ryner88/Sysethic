import pathlib,sys,unittest,json,os,re,traceback
P=pathlib.Path(sys.argv[1]);sys.path[:0]=[str(P/'tests'),str(P/'components')]
import root_completion as fixture
from unittest.mock import patch
d=fixture.g.dispatcher;send=d._send;recv=d._recv

def diagnostic_send(sock,value):
 if value.get('kind')=='failure':
  error=sys.exception();code=str(error) if isinstance(error,fixture.w.Stop) else None
  if code is not None and re.fullmatch('[a-zA-Z0-9_:-]{1,128}',code) is None:code='REDACTED'
  frames=[] if error is None else [{'file':pathlib.Path(x.filename).name,'function':x.name,'line':x.lineno} for x in traceback.extract_tb(error.__traceback__)[-16:]]
  value={'kind':'failure','body':{'status':'HOLD','error_type':type(error).__name__,'code':code,'frames':frames}}
 return send(sock,value)

def diagnostic_recv(sock,**kwargs):
 value=recv(sock,**kwargs)
 if os.geteuid()==0 and value.get('kind')=='failure':
  body=value.get('body',{});allowed={k:body[k] for k in ('status','error_type','code','frames') if k in body};print('SYNTHETIC_ACTOR_DIAGNOSTIC='+json.dumps(allowed),file=sys.stderr,flush=True)
 return value
with patch.object(d,'_send',diagnostic_send),patch.object(d,'_recv',diagnostic_recv):
 suite=unittest.defaultTestLoader.loadTestsFromTestCase(fixture.RootCompletion);result=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
