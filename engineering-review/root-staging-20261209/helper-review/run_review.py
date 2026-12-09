import pathlib,hashlib,json,os,subprocess,shutil,stat
R=pathlib.Path(__file__).resolve().parent;P=R.parent/'root-staging-preparation-20261209';C=R.parent/'candidate-journal-age-r3';sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert os.geteuid()==1000
assert sha(P/'SHA256SUMS')=='54bdd8951b3aa3ec5a7d5373227e9ee2e4c1e2b35d058bbfe6905f5b8d5181c5'
rows={}
for line in (P/'SHA256SUMS').read_text().splitlines():
 h,n=line.split(maxsplit=1);assert sha(P/n)==h;rows[n]=h
assert sha(P/'stage_r3.py')=='38ee6ea3325b6f2fb08d054f56cbed8de462624abcbb59273270d2b107a6eaa4'
assert sha(C/'SHA256SUMS')=='8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58'
for line in (C/'SHA256SUMS').read_text().splitlines():
 h,n=line.split(maxsplit=1);assert sha(C/n)==h
b=pathlib.Path('/usr/bin/python3.12');st=b.stat();assert sha(b)=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410' and st.st_uid==0 and not st.st_mode&0o022
(R/'copy').mkdir()
for name in rows:shutil.copyfile(P/name,R/'copy'/name)
unlisted=[str(p.relative_to(P)) for p in P.rglob('*') if p.is_file() and str(p.relative_to(P)) not in set(rows)|{'SHA256SUMS'}]
auth={'helper':sha(P/'stage_r3.py'),'preparation_manifest':sha(P/'SHA256SUMS'),'preparation_indexed_files':rows,'preparation_unindexed_files':unlisted,'candidate_manifest':sha(C/'SHA256SUMS'),'source_mode':oct(stat.S_IMODE(C.stat().st_mode)),'source_uid':C.stat().st_uid,'source_gid':C.stat().st_gid,'interpreter':{'path':str(b),'sha256':sha(b),'version':subprocess.run([str(b),'--version'],capture_output=True,text=True).stdout.strip()},'execution_uid':os.geteuid(),'execution_gid':os.getegid()}
(R/'AUTHENTICATION.json').write_text(json.dumps(auth,indent=2)+'\n')
cmd=[str(b),'-I','-S','-B',str(R/'copy/test_stage_r3.py')];env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'};p=subprocess.run(cmd,cwd='/tmp',env=env,capture_output=True);(R/'tests.stdout').write_bytes(p.stdout);(R/'tests.stderr').write_bytes(p.stderr);(R/'test-command.json').write_text(json.dumps({'argv':cmd,'env':env,'cwd':'/tmp','exit':p.returncode},indent=2)+'\n');assert p.returncode==0
print(json.dumps({'auth':auth,'tests_exit':p.returncode},indent=2))
