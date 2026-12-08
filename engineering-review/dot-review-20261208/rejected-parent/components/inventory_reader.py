"""Bounded descriptor-only distribution metadata reader. No package imports/entry points."""
import collections,email.parser,email.policy,hashlib,json,os,re,stat,sys
from pathlib import Path
SITE='/opt/saaoe/venv/lib/python3.12/site-packages'
EXPECTED_PYTHON='3.12.3'
EXPECTED_PACKAGES_SHA256='888b612ec8dc6f13a59609b6533c580f71814c2ad3f12a1f7229ced247ec61f3'
MAX_ENTRIES=4096;MAX_RECORDS=256;MAX_FILE=2*1024*1024;MAX_TOTAL=16*1024*1024;MAX_HEADERS=512;MAX_LINE=16384;MAX_LINES=16384
MAX_PHYSICAL_HEADERS=2048;MAX_CONTINUATIONS=1792;MAX_FIELD_BYTES=128*1024
FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
class InventoryError(RuntimeError):pass
def require(ok,code):
 if not ok:raise InventoryError(code)
def digest(data):return hashlib.sha256(data).hexdigest()
def inventory_digest(packages):return digest(json.dumps(packages).encode())
def signature(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
def mount(fd):
 fields=[x.split(':',1)[1].strip() for x in Path('/proc/self/fdinfo/'+str(fd)).read_text().splitlines() if x.startswith('mnt_id:')]
 require(len(fields)==1 and fields[0].isdigit(),'mount_identity_unavailable');return fields[0]
def same(parent,name,fd):
 a=os.stat(name,dir_fd=parent,follow_symlinks=False);b=os.fstat(fd)
 require((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and not stat.S_ISLNK(a.st_mode) and a.st_dev==os.fstat(parent).st_dev and mount(parent)==mount(fd),'path_substitution_or_mount')
def open_directory(path):
 raw=os.fspath(path);require(isinstance(raw,str) and raw.startswith('/') and not raw.startswith('//') and os.path.normpath(raw)==raw and '..' not in Path(raw).parts,'canonical_path_required')
 fd=os.open('/',FLAGS)
 try:
  for part in Path(raw).parts[1:]:
   child=os.open(part,FLAGS,dir_fd=fd)
   try:same(fd,part,child)
   except BaseException:os.close(child);raise
   os.close(fd);fd=child
  return fd
 except BaseException:os.close(fd);raise
def names(fd):
 result=[]
 with os.scandir(fd) as entries:
  for item in entries:
   require(len(result)<MAX_ENTRIES,'entry_count_exceeded');result.append(item.name)
 return sorted(result)
def safe_directory(fd,uid,gid):
 s=os.fstat(fd);require(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid) in {(uid,gid),(0,0)} and not s.st_mode&0o022,'metadata_directory_owner_or_mode')
def read_file(parent,name,uid,gid,*,limit=MAX_FILE):
 require(isinstance(name,str) and name not in {'','.','..'} and '/' not in name,'single_component_required')
 fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
 try:
  before=os.fstat(fd);require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and (before.st_uid,before.st_gid) in {(uid,gid),(0,0)} and not before.st_mode&0o022 and before.st_size<=limit,'metadata_file_owner_mode_type_or_size')
  same(parent,name,fd);data=b''
  while True:
   part=os.read(fd,min(65536,limit+1-len(data)))
   if not part:break
   data+=part;require(len(data)<=limit,'metadata_file_size_exceeded')
  require(signature(before)==signature(os.fstat(fd))==signature(os.stat(name,dir_fd=parent,follow_symlinks=False)),'metadata_changed_during_read')
  return data,signature(before)
 finally:os.close(fd)
def header_accounting(lines):
 logical=physical=continuations=field_bytes=maximum_field_bytes=0;counts=collections.Counter()
 for line in lines:
  if not line:break
  require(not any(c in line for c in '\v\f\x1c\x1d\x1e\x85\u2028\u2029'),'metadata_header_separator')
  physical+=1;require(physical<=MAX_PHYSICAL_HEADERS,'metadata_physical_header_count')
  if line.startswith((' ','\t')):
   require(logical>0,'metadata_parse_defect');continuations+=1
   require(continuations<=MAX_CONTINUATIONS,'metadata_continuation_count');field_bytes+=len(line.encode('utf-8'))+1
  else:
   match=re.match(r'^([A-Za-z0-9-]{1,128}):',line);require(match is not None,'metadata_parse_defect')
   logical+=1;require(logical<=MAX_HEADERS,'metadata_header_count');counts[match.group(1).lower()]+=1;field_bytes=len(line.encode('utf-8'))+1
  require(field_bytes<=MAX_FIELD_BYTES,'metadata_folded_field_size');maximum_field_bytes=max(maximum_field_bytes,field_bytes)
 return {'logical_fields':logical,'physical_header_lines':physical,'continuation_lines':continuations,'repeated_occurrences':sum(n-1 for n in counts.values()),'maximum_field_bytes':maximum_field_bytes}

def parse_distribution(data):
 require(isinstance(data,bytes) and len(data)<=MAX_FILE,'metadata_size')
 require(data.count(b'\n')<=MAX_LINES,'metadata_line_count')
 try:text=data.decode('utf-8','strict')
 except UnicodeDecodeError:raise InventoryError('metadata_not_utf8') from None
 require('\x00' not in text,'metadata_nul')
 require(re.search(r'\r(?!\n)',text) is None,'metadata_lone_cr')
 # Only LF and CRLF delimit lines. Unicode separators are never framing.
 lines=[x[:-1] if x.endswith('\r') else x for x in text.split('\n')]
 require(len(lines)-(1 if text.endswith('\n') else 0)<=MAX_LINES,'metadata_line_count')
 require(all(len(x)<=MAX_LINE for x in lines),'metadata_line_length')
 header_accounting(lines)
 message=email.parser.HeaderParser(policy=email.policy.compat32).parsestr(text,headersonly=True);require(not message.defects,'metadata_parse_defect')
 for field in ['Name','Version']:require(len(message.get_all(field,[]))==1,'missing_or_duplicate_identity_header')
 name=message['Name'];version=message['Version']
 require(isinstance(name,str) and isinstance(version,str),'identity_header_type')
 require(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?',name) is not None,'distribution_name_invalid')
 require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.!+_-]{0,127}',version) is not None,'distribution_version_invalid')
 return name,version
def _scan(fd,uid,gid,*,hook):
 before=signature(os.fstat(fd));entries=names(fd);records=[];canonical=set();proof=[];total=0;directory_signatures={}
 for entry in entries:
  if entry.endswith(('.dist-info','.egg-info')):
   require(len(records)<MAX_RECORDS,'distribution_count_exceeded');info=os.stat(entry,dir_fd=fd,follow_symlinks=False);require(stat.S_ISDIR(info.st_mode),'distribution_directory_required')
   child=os.open(entry,FLAGS,dir_fd=fd)
   try:
    same(fd,entry,child);safe_directory(child,uid,gid);directory_before=signature(os.fstat(child));filename='METADATA' if entry.endswith('.dist-info') else 'PKG-INFO';raw,file_sig=read_file(child,filename,uid,gid)
    total+=len(raw);require(total<=MAX_TOTAL,'metadata_total_size_exceeded');name,version=parse_distribution(raw);key=re.sub(r'[-_.]+','-',name).lower();require(key not in canonical,'duplicate_distribution_identity');canonical.add(key);records.append((name,version))
    hook('metadata_read',entry)
    require(directory_before==signature(os.fstat(child)),'metadata_directory_changed');same(fd,entry,child);again,again_sig=read_file(child,filename,uid,gid);require(file_sig==again_sig and raw==again,'metadata_changed_after_read')
    directory_signatures[entry]=directory_before;proof.append((entry,filename,file_sig,digest(raw)))
   finally:os.close(child)
  elif entry.endswith('.pth'):
   raw,file_sig=read_file(fd,entry,uid,gid,limit=65536);total+=len(raw);require(total<=MAX_TOTAL,'metadata_total_size_exceeded')
   try:lines=raw.decode('utf-8','strict').splitlines()
   except UnicodeDecodeError:raise InventoryError('pth_not_utf8') from None
   # Baseline has no .pth execution. Never emulate executable/path extensions.
   require(not any(x.startswith(('import ','import\t')) for x in lines),'pth_executable_line_requires_review')
   require(all(not x.strip() or x.startswith('#') for x in lines),'pth_path_extension_requires_review');proof.append((entry,None,file_sig,digest(raw)))
 require(records,'empty_application_inventory');hook('scan_complete',None)
 require(entries==names(fd) and before==signature(os.fstat(fd)),'metadata_root_changed')
 # Second descriptor pass rejects changes between records without trusting mtime alone.
 for entry,filename,old_sig,old_digest in proof:
  child=None
  try:
   if filename is not None:
    child=os.open(entry,FLAGS,dir_fd=fd);same(fd,entry,child);safe_directory(child,uid,gid);require(signature(os.fstat(child))==directory_signatures[entry],'metadata_directory_changed');raw,new_sig=read_file(child,filename,uid,gid)
    same(fd,entry,child);require(signature(os.fstat(child))==directory_signatures[entry],'metadata_directory_changed')
   else:raw,new_sig=read_file(fd,entry,uid,gid,limit=65536)
   require(new_sig==old_sig and digest(raw)==old_digest,'metadata_changed_across_inventory')
  finally:
   if child is not None:os.close(child)
 hook('second_pass_complete',None)
 require(entries==names(fd) and before==signature(os.fstat(fd)),'metadata_root_changed')
 # Final bounded namespace/stat pass, after all second-pass content reads.
 for entry,filename,old_sig,_ in proof:
  child=None
  try:
   if filename is not None:
    child=os.open(entry,FLAGS,dir_fd=fd);same(fd,entry,child);require(signature(os.fstat(child))==directory_signatures[entry],'metadata_directory_changed');info=os.stat(filename,dir_fd=child,follow_symlinks=False)
   else:info=os.stat(entry,dir_fd=fd,follow_symlinks=False)
   require(signature(info)==old_sig,'metadata_namespace_changed')
  finally:
   if child is not None:os.close(child)
 require(entries==names(fd) and before==signature(os.fstat(fd)),'metadata_root_changed')
 return sorted(records),proof
def read_inventory(site,*,uid,gid,python_version,expected_packages_sha256=None,hook=lambda event,name:None):
 require(isinstance(python_version,str) and re.fullmatch(r'3\.[0-9]+\.[0-9]+',python_version) is not None,'python_version_invalid')
 fd=open_directory(site)
 try:
  safe_directory(fd,uid,gid);identity=(signature(os.fstat(fd)),mount(fd));packages,proof=_scan(fd,uid,gid,hook=hook)
  other=open_directory(site)
  try:require(identity==(signature(os.fstat(other)),mount(other)),'metadata_root_substituted')
  finally:os.close(other)
 finally:os.close(fd)
 packages=[list(x) for x in packages];fingerprint=inventory_digest(packages)
 if expected_packages_sha256 is not None:require(fingerprint==expected_packages_sha256,'approved_application_inventory_mismatch')
 return {'versions':{'python':python_version,'packages':packages},'packages_sha256':fingerprint,'metadata_sha256':digest(json.dumps(proof,sort_keys=True).encode()),'distribution_count':len(packages)}
def production_inventory():
 require(sys.flags.isolated and sys.flags.no_site and sys.version.split()[0]==EXPECTED_PYTHON,'trusted_python_version_required')
 # Fixed roots only; no environment variables, runtime discovery or .pth path following.
 venv=Path(SITE).parents[2];fd=open_directory(venv)
 try:raw,_=read_file(fd,'pyvenv.cfg',996,987,limit=65536)
 finally:os.close(fd)
 try:lines=raw.decode('utf-8').splitlines()
 except UnicodeDecodeError:raise InventoryError('venv_config_not_utf8') from None
 config={}
 for line in lines:
  if not line.strip():continue
  require('=' in line,'venv_config_malformed');key,value=[x.strip() for x in line.split('=',1)];require(key not in config and key in {'home','include-system-site-packages','version','executable','command'},'venv_config_unknown_or_duplicate');config[key]=value
 require(config.get('home')=='/usr/bin' and config.get('executable')=='/usr/bin/python3.12' and config.get('version')==EXPECTED_PYTHON and config.get('include-system-site-packages')=='false','venv_layout_binding_changed')
 return read_inventory(SITE,uid=996,gid=987,python_version=EXPECTED_PYTHON,expected_packages_sha256=EXPECTED_PACKAGES_SHA256)
