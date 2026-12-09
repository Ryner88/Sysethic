/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent LANG=C.UTF-8 /usr/bin/python3.12 -I -S -B - <<'PY'
import os,stat,hashlib
p='/home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/staging-auth-independent-review-20261209-030000Z/authenticate_exact_r3.py'
f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
try:
 s=os.fstat(f)
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>65536:raise SystemExit('checker_type_or_size')
 with os.fdopen(f,'rb',closefd=False) as stream:raw=stream.read(65537)
 if len(raw)!=s.st_size or hashlib.sha256(raw).hexdigest()!='78296009ab97d5d0912a8617a57703d3204db0897191494a891f32b2a524f846':raise SystemExit('checker_identity')
finally:os.close(f)
exec(compile(raw,p,'exec'),{'__name__':'__main__','__file__':p})
PY
