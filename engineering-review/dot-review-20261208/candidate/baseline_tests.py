"""Run inherited suites against this candidate; prohibit IP connections and DNS."""
import pathlib,sys,json,unittest,socket,os
P=pathlib.Path(__file__).resolve().parent
sys.path[:0]=[str(P/'components'),str(P/'tests'),str(P/'tests/fixtures')]
def audit(event,args):
 if event=='socket.connect' and getattr(args[0],'family',None) in (socket.AF_INET,socket.AF_INET6):raise AssertionError('IP network forbidden in synthetic regressions')
 if event=='socket.getaddrinfo':raise AssertionError('DNS forbidden in synthetic regressions')
sys.addaudithook(audit)
os.environ.clear();os.environ.update(PATH='/usr/bin:/bin',HOME='/nonexistent',LANG='C.UTF-8',PYTHONDONTWRITEBYTECODE='1')
mode=sys.argv[1];assert mode in ('baseline','helpers')
suite=unittest.defaultTestLoader.loadTestsFromNames(json.loads((P/'baseline-test-modules.json').read_text())) if mode=='baseline' else unittest.defaultTestLoader.discover(str(P/'tests/fixtures/tests'),pattern='test_*.py',top_level_dir=str(P/'tests/fixtures'))
r=unittest.TextTestRunner(verbosity=2).run(suite)
summary={'scope':'inherited tests executed against current candidate components','tests':r.testsRun,'passes':r.testsRun-len(r.failures)-len(r.errors)-len(r.skipped),'failures':len(r.failures),'errors':len(r.errors),'skips':len(r.skipped),'skip_reasons':[reason for _,reason in r.skipped]}
(P/'evidence'/(mode+'-summary.json')).write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary));raise SystemExit(not r.wasSuccessful())
