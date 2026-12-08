"""Each suite gets a fresh interpreter: legacy fixtures replace sys.modules."""
from pathlib import Path
import subprocess,json,re,sys
P=Path(__file__).resolve().parent
results=[]
for path in sorted((P/'tests').glob('test_startup*.py')):
 result=subprocess.run(['/usr/bin/python3.12','-I','-S','-B',str(path)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60)
 (P/'evidence'/(path.stem+'-isolated.log')).write_bytes(result.stdout)
 match=re.search(rb'Ran (\d+) tests?',result.stdout)
 results.append({'suite':path.name,'tests':int(match.group(1)) if match else None,'returncode':result.returncode,'pass':result.returncode==0})
report={'scope':'synthetic tests; systemd manager and root ownership modeled where stated; no production execution','suites':results,'tests':sum(r['tests'] or 0 for r in results),'all_suites_pass':all(r['pass'] for r in results)}
(P/'evidence/startup-test-results.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report));sys.exit(0 if report['all_suites_pass'] else 1)
