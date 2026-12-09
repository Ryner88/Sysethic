import pathlib,hashlib,os,stat,json,ast,subprocess
R=pathlib.Path(__file__).resolve().parent;P=R.parent/'root-staging-operator-package-20261209';sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest();bootstrap=(P/'BOOTSTRAP.py').read_bytes();command=(P/'PROPOSED-COMMAND.sh').read_bytes();ast.parse(bootstrap)
assert command.split(b"<<'PY'\n",1)[1]==bootstrap+b'PY\n'
assert command.startswith(b'/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent LANG=C.UTF-8 /usr/bin/python3.12 -I -S -B - ')
assert b"38ee6ea3325b6f2fb08d054f56cbed8de462624abcbb59273270d2b107a6eaa4" in bootstrap
records={}
for name,expected in [('/usr/bin/env','886e5fa8be716b03eeda48856e0f04493f2969fc148fb7812594ffac647fa050'),('/usr/bin/sudo','6ae6665cc51295ea8aaba94a3377dafa563f950aafc6296c0704fb33401a31ff')]:
 p=pathlib.Path(name);s=p.stat();assert stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and not s.st_mode&0o022 and sha(p)==expected;records[name]={'sha256':sha(p),'mode':oct(stat.S_IMODE(s.st_mode)),'uid':s.st_uid,'gid':s.st_gid}
for name in ['BOOTSTRAP.py','PROPOSED-COMMAND.sh']:(R/name).write_bytes((P/name).read_bytes())
p=subprocess.run(['/bin/bash','-n',str(R/'PROPOSED-COMMAND.sh')],capture_output=True);assert p.returncode==0
(R/'launch-syntax.stdout').write_bytes(p.stdout);(R/'launch-syntax.stderr').write_bytes(p.stderr)
(R/'LAUNCH-REVIEW.json').write_text(json.dumps({'bootstrap_sha256':sha(P/'BOOTSTRAP.py'),'command_sha256':sha(P/'PROPOSED-COMMAND.sh'),'syntax_command':['/bin/bash','-n',str(R/'PROPOSED-COMMAND.sh')],'syntax_exit':p.returncode,'bootstrap_ast_parse':'PASS','heredoc_exactly_matches_bootstrap':True,'tools_independently_measured':records,'sudo_or_bootstrap_executed':False,'short_helper_not_created_by_reviewer':True,'condition':'Exact reviewed bytes must be supplied by operator literal command; no direct workspace-path script execution'},indent=2)+'\n')
print((R/'LAUNCH-REVIEW.json').read_text())
