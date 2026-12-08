"""Bounded read-only stat inventory; no object contents or Git execution."""
import os,stat,json
from pathlib import Path
assert os.getuid()==0
root=Path('/opt/saaoe/.git/objects');rows=[];directories=0;total=0
for parent,dirs,files in os.walk(root,followlinks=False):
 directories+=1
 if directories>512 or len(Path(parent).relative_to(root).parts)>3:raise RuntimeError('directory_budget')
 for name in dirs+files:
  p=Path(parent)/name;s=p.lstat()
  if len(rows)>=4096:raise RuntimeError('entry_budget')
  if stat.S_ISREG(s.st_mode):total+=s.st_size
  rows.append({'name':str(p.relative_to(root)),'bytes':s.st_size,'nlink':s.st_nlink,'uid':s.st_uid,'gid':s.st_gid,'mode':oct(stat.S_IMODE(s.st_mode)),'regular':stat.S_ISREG(s.st_mode),'symlink':stat.S_ISLNK(s.st_mode)})
v=os.statvfs('/tmp');print(json.dumps({'directories':directories,'entries':len(rows),'regular_bytes':total,'rejected_predicate_objects':[x for x in rows if not x['regular'] and x['name'].count('/')>0 or x['regular'] and (x['nlink']!=1 or x['bytes']>64*1024*1024)],'largest_regular_files':sorted([x for x in rows if x['regular']],key=lambda x:x['bytes'],reverse=True)[:5],'available_bytes':v.f_bavail*v.f_frsize,'reserve_bytes':v.f_blocks*v.f_frsize//10,'object_contents_read':False,'writes':0,'production_execution':'HOLD'},sort_keys=True))
