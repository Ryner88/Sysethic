import pathlib,json,hashlib,re
R=pathlib.Path(__file__).resolve().parent;E=R.parent/'journal-age-r3-root-handoff';sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest();rows={}
for line in (E/'SHA256SUMS').read_text().splitlines():
 h,n=line.split(maxsplit=1);assert sha(E/n)==h;rows[n]=h
assert {str(p.relative_to(E)) for p in E.rglob('*') if p.is_file()}==set(rows)|{'SHA256SUMS'}
record=json.loads((E/'root-evidence/result.json').read_text());assert sum(r['tests'] for r in record['tests'])==59
for row in record['tests']:
 p=E/'root-evidence'/(row['suite']+'.log');raw=p.read_bytes();assert sha(p)==row['log_sha256'];assert int(re.findall(rb'Ran (\d+) tests?',raw)[-1])==row['tests'];assert raw.rstrip().endswith(b'OK') and row['returncode']==row['skips']==0
(R/'historical-root-authentication.json').write_text(json.dumps({'scope':'authenticated historical operator records only, independently executed root tests: 0','handoff_manifest':sha(E/'SHA256SUMS'),'files':len(rows),'recorded_passes':59,'recorded_skips':0},indent=2)+'\n')
