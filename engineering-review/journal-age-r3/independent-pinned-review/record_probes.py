import pathlib,json,subprocess,os,time
R=pathlib.Path(__file__).resolve().parent;records=[]
for name,args in [('probes-parent',['probes.py',str(R.parent/'candidate-attempt-guard-r2')]),('probes-r3',['probes.py',str(R.parent/'candidate-journal-age-r3')]),('attempt-probe',['attempt_probe.py'])]:
 command=['/usr/bin/python3.12','-I','-S','-B',str(R/args[0]),*args[1:]];env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1','TMPDIR':str(R/'tmp')};p=subprocess.run(command,cwd='/tmp',env=env,capture_output=True);(R/(name+'.json')).write_bytes(p.stdout);(R/(name+'.stderr')).write_bytes(p.stderr);records.append({'name':name,'argv':command,'cwd':'/tmp','env':env,'exit':p.returncode});assert p.returncode==0
(R/'probe-commands.json').write_text(json.dumps(records,indent=2)+'\n')
