"""Render inert copies of real policy dictionaries. Never loads/starts units."""
import sys,pathlib,json,subprocess,hashlib
P=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(P/'components'))
import capture_session, capture_profile, completion_profile, isolated_verify
b=capture_session.root_budget('a'*32)
profiles={'capture':capture_profile.properties('a'*32,budget=b),'finalizer':completion_profile.properties(b),'verify':isolated_verify.properties(b,'20261203T000000Z-aaaaaaaa')}
root=P/'static-profiles';root.mkdir(exist_ok=True)
for name,props in profiles.items():
 lines=['# INERT STATIC REVIEW COPY. No runtime authorization.','[Unit]','Description=SysEthic isolated policy syntax review','[Service]','ExecStart=/usr/bin/false']
 lines += [k+'='+v for k,v in props.items()]
 (root/('sysethic-review-'+name+'.service')).write_text('\n'.join(lines)+'\n')
args=['/usr/bin/systemd-analyze','verify',*[str(root/('sysethic-review-'+n+'.service')) for n in profiles]]
r=subprocess.run(args,env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C'},capture_output=True,timeout=30)
(P/'evidence/static-unit-verify.log').write_bytes(r.stdout+r.stderr)
result={'returncode':r.returncode,'profiles':list(profiles),'exec_start':'/usr/bin/false; intentionally inert','scope':'syntax only; no unit loaded or started; no runtime accessibility claim','services_started':0,'log_sha256':hashlib.sha256(r.stdout+r.stderr).hexdigest()}
(P/'evidence/static-unit-verify.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result));raise SystemExit(r.returncode)
