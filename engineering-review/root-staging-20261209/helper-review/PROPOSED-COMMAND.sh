/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent LANG=C.UTF-8 /usr/bin/python3.12 -I -S -B - <<'PY'
import os,stat,hashlib
p='/home/atlas/apps/Sysethic/se-stage-reviewed-r3.py'
f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
try:
 s=os.fstat(f)
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>65536:raise SystemExit('helper_type_or_size')
 with os.fdopen(f,'rb',closefd=False) as stream:raw=stream.read(65537)
 if len(raw)!=s.st_size or hashlib.sha256(raw).hexdigest()!='38ee6ea3325b6f2fb08d054f56cbed8de462624abcbb59273270d2b107a6eaa4':raise SystemExit('helper_identity')
finally:os.close(f)
exec(compile(raw,p,'exec'),{'__name__':'__main__','__file__':p})
PY
