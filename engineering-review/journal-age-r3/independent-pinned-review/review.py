import pathlib,hashlib,json,shutil,subprocess,os,tarfile,time
R=pathlib.Path(__file__).resolve().parent; B=R.parent; C=B/'candidate-journal-age-r3'; P=B/'candidate-attempt-guard-r2'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def verify(root):
 rows={}
 for line in (root/'SHA256SUMS').read_text().splitlines():
  h,n=line.split(maxsplit=1);n=n.lstrip('*');assert n not in rows and not pathlib.Path(n).is_absolute() and '..' not in pathlib.Path(n).parts;rows[n]=h;assert sha(root/n)==h,n
 actual={str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()};assert actual==set(rows)|{'SHA256SUMS'},(actual-set(rows),set(rows)-actual)
 assert not any(p.is_symlink() for p in root.rglob('*'))
 return {'manifest':sha(root/'SHA256SUMS'),'entries':len(rows),'exact_namespace':True}
result={'identity':'independent_r3_reviewer, delegated AI technical reviewer, separate from implementer, same VPS environment','uid':os.geteuid(),'gid':os.getegid(),'candidate':verify(C),'parent':verify(P),'root_export':verify(B/'journal-age-r3-root-handoff/root-evidence'),'tools':{}}
assert result['candidate']['manifest']=='8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58'
archive=B/'candidate-journal-age-r3.tar.gz';assert sha(archive)=='2cd177fd0c0a469e10d1ee33026f1e1e37bff5b50717ea3a64111e55e3b0a46c';result['archive']=sha(archive)
with tarfile.open(archive) as t:
 members=t.getmembers();files={m.name:m for m in members if m.isfile()};assert len(files)==416;assert not any(m.issym() or m.islnk() or m.isdev() for m in members)
 for name,m in files.items():
  parts=pathlib.PurePosixPath(name).parts;assert '..' not in parts and not name.startswith('/');rel='/'.join(parts[1:]);assert hashlib.sha256(t.extractfile(m).read()).hexdigest()==sha(C/rel),name
result['archive_members_authenticated']=len(files)
for tool,expected in [('/usr/bin/python3.12','6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'),('/usr/bin/age','529450dfeaf3055cb24d76789d0b1f5eb8cd23e03dc4add64f84776df1272b02')]:
 p=pathlib.Path(tool);s=p.stat();assert sha(p)==expected and s.st_uid==0 and s.st_mode&0o022==0;v=subprocess.run([tool,'--version'],capture_output=True,text=True);result['tools'][tool]={'sha256':sha(p),'version':v.stdout.strip(),'stderr':v.stderr,'exit':v.returncode,'uid':s.st_uid,'mode':oct(s.st_mode)}
(R/'authentication.json').write_text(json.dumps(result,indent=2)+'\n');shutil.copytree(C,R/'copy');print(json.dumps(result),flush=True)
cmd=['/usr/bin/python3.12','-I','-S','-B',str(R/'copy/run_all.py')];start=time.time()
with (R/'full-run.stdout').open('w') as out,(R/'full-run.stderr').open('w') as err:
 run=subprocess.run(cmd,cwd='/tmp',env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1','TMPDIR':str(R/'tmp')},stdout=out,stderr=err)
(R/'full-run-command.json').write_text(json.dumps({'argv':cmd,'cwd':'/tmp','exit':run.returncode,'elapsed_seconds':time.time()-start,'env':{'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1','TMPDIR':str(R/'tmp')}},indent=2)+'\n');print('FULL EXIT',run.returncode,flush=True)
