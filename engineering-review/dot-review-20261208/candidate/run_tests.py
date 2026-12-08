"""Separate-process regression driver. No real network; no root or unit execution."""
import pathlib,subprocess,sys,json,os,hashlib
P=pathlib.Path(__file__).resolve().parent
suites={'deadline':['tests/test_capture_deadline.py'],'inventory':['tests/test_budgeted_inventory.py'],'adapter':['tests/test_attested_release.py'],'session':['tests/test_capture_session.py'],'profile':['tests/test_capture_profile.py'],'coordinator':['regressions/test_capture_coordinator.py'],'core':['regressions/run_core_regressions.py'],'attestation':['test_r2_integration','test_r2_manager','test_scale','test_r3_security','test_independent_security']}
results={}
for name in sys.argv[1:] or list(suites):
 args=suites[name]
 if name=='attestation':
  code="import sys,unittest,importlib;sys.path[:0]="+repr([str(P/'components'),str(P/'regressions')])+";s=unittest.TestSuite();\nfor name in "+repr(args)+":\n m=importlib.import_module(name)\n for cls in vars(m).values():\n  if isinstance(cls,type) and issubclass(cls,unittest.TestCase) and cls.__module__==name:\n   names=[n for n in cls.__dict__ if n.startswith('test_')] if name=='test_scale' else unittest.defaultTestLoader.getTestCaseNames(cls)\n   s.addTests(cls(n) for n in names)\nr=unittest.TextTestRunner(verbosity=2).run(s);raise SystemExit(not r.wasSuccessful())"
  command=[sys.executable,'-I','-S','-B','-c',code]
 else:command=[sys.executable,'-I','-S','-B',str(P/args[0])]
 result=subprocess.run(command,cwd='/tmp',env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
 import re
 match=re.search(rb'Ran (\d+) tests?',result.stdout);tests=int(match[1]) if match else None
 log=P/'evidence'/(name+'-regression.log');log.write_bytes(result.stdout)
 results[name]={'returncode':result.returncode,'tests':tests,'log_sha256':hashlib.sha256(result.stdout).hexdigest()}
 print(json.dumps({name:results[name]}),flush=True)
(P/'evidence/regression-summary.json').write_text(json.dumps(results,indent=2)+'\n')
raise SystemExit(any(r['returncode']!=0 for r in results.values()))
