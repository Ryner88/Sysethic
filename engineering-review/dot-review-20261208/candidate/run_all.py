"""Sequential isolated regression executions. No production or systemd entry."""
import pathlib,subprocess,json,sys,os,re,hashlib,time
P=pathlib.Path(__file__).resolve().parent
ENV={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'}
commands=[('capture_and_attestation',[str(P/'run_tests.py')]),('baseline',[str(P/'baseline_tests.py'),'baseline']),('helpers',[str(P/'baseline_tests.py'),'helpers'])]
for name in ['test_startup_bridge', 'test_startup_broker_identity', 'test_startup_build','test_build_reproducible', 'test_startup_credentials', 'test_startup_launcher', 'test_startup_runtime', 'test_captured_qualification', 'test_completion_journal', 'test_capture_evidence', 'test_gate1_completion','test_root_attempts','test_attempt_generation', 'test_completion_observer', 'test_completion_profile', 'test_finalizer_launcher', 'test_operator_entry', 'test_authority_fixture_contract', 'test_completion_fixture_identity', 'test_completion_fixture_paths', 'test_artifact_descriptors', 'test_safe_validation', 'test_gate_preflight', 'test_readiness_checks', 'test_unit_lifetime', 'test_isolated_verify', 'test_kernel_guard', 'test_source_probe_contract', 'test_completion_rpc_deadline', 'test_deployment_scale']:
 commands.append((name,[str(P/'tests'/(name+'.py'))]))
results=[]
for name,args in commands:
 started=time.monotonic();result=subprocess.run(['/usr/bin/python3.12','-I','-S','-B',*args],cwd='/tmp',env=ENV,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=600);raw=result.stdout;(P/'evidence'/('full-'+name+'.log')).write_bytes(raw);matches=re.findall(rb'Ran (\d+) tests?',raw)
 if name=='capture_and_attestation':
  detail=json.loads((P/'evidence/regression-summary.json').read_text());tests=sum(x['tests'] or 0 for x in detail.values());failures=None;errors=None;skips=None
 elif name in ('baseline','helpers'):
  detail=json.loads((P/'evidence'/(name+'-summary.json')).read_text());tests=detail['tests'];failures=detail['failures'];errors=detail['errors'];skips=detail['skips']
 else:
  tests=int(matches[-1]) if matches else 0;detail={};last=raw.decode(errors='replace').split('FAILED (')[-1] if b'FAILED (' in raw else '';failures=int(re.search(r'failures=(\d+)',last)[1]) if re.search(r'failures=(\d+)',last) else 0;errors=int(re.search(r'errors=(\d+)',last)[1]) if re.search(r'errors=(\d+)',last) else 0;skip=re.search(rb'(?:skipped|skips)=(\d+)',raw);skips=int(skip[1]) if skip else 0
 row={'suite':name,'returncode':result.returncode,'tests':tests,'failures':failures,'errors':errors,'skips':skips,'log_sha256':hashlib.sha256(raw).hexdigest(),'elapsed_seconds':round(time.monotonic()-started,3)};results.append(row);print(json.dumps(row),flush=True)
 report={'scope':'fresh sequential synthetic executions; inherited tests overlap; root transitions and systemd observations modeled where specified; no real B2','suites':results,'tests':sum(x['tests'] for x in results),'all_suites_pass':all(x['returncode']==0 for x in results),'actual_privileged_execution':False,'actual_systemd_execution':False,'production_operations':0}
 (P/'evidence/full-regression-results.json').write_text(json.dumps(report,indent=2)+'\n')
sys.exit(0 if report['all_suites_pass'] else 1)
