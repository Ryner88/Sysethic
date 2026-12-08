"""Isolated attestation implementation candidate. No production dispatcher/CLI.
Only an externally authenticated reference digest authorizes records. Deployment
measurements cannot create that authority. No Git or application-code execution.
"""
import array,ctypes,datetime,fcntl,hashlib,json,os,re,socket,stat,struct,time
from types import MappingProxyType
from dataclasses import dataclass,field

class Reject(RuntimeError):pass
def require(value,code):
 if not value:raise Reject(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode('utf-8')
def signature(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def pairs(values):
 d={}
 for k,v in values:require(k not in d,'json_duplicate_key');d[k]=v
 return d
def parse(raw):
 require(type(raw) is bytes and len(raw)<=8*1024*1024,'json_size')
 # Bound nesting before invoking JSON's recursive parser; quoted escapes do not count.
 depth=0;quoted=False;escaped=False
 for c in raw:
  if quoted:
   if escaped:escaped=False
   elif c==92:escaped=True
   elif c==34:quoted=False
  elif c==34:quoted=True
  elif c in (91,123):depth+=1;require(depth<=16,'json_depth')
  elif c in (93,125):depth-=1;require(depth>=0,'json_structure')
 require(depth==0 and not quoted,'json_structure')
 def number(s):require(len(s.lstrip('-'))<=20,'json_integer_bound');v=int(s);require(0<=v<=2**64-1,'json_integer_bound');return v
 def invalid(s):raise Reject('json_number_type')
 try:return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_int=number,parse_float=invalid,parse_constant=invalid)
 except (UnicodeError,ValueError,RecursionError):raise Reject('json_invalid') from None

def schema_check(v,s):
 if 'oneOf' in s:
  matches=0
  for option in s['oneOf']:
   try:schema_check(v,option);matches+=1
   except Reject:pass
  require(matches==1,'schema_one_of');return
 if 'const' in s:require(type(v)==type(s['const']) and v==s['const'],'schema_const')
 if 'enum' in s:require(v in s['enum'],'schema_enum')
 t=s.get('type')
 if t=='object':
  require(type(v) is dict,'schema_object');props=s['properties'];require(set(s['required'])<=set(v),'schema_required');require(not(set(v)-set(props)),'schema_unknown')
  for k,x in v.items():schema_check(x,props[k])
 elif t=='array':
  require(type(v) is list and s.get('minItems',0)<=len(v)<=s.get('maxItems',16384),'schema_array')
  for x in v:schema_check(x,s['items'])
 elif t=='string':
  require(type(v) is str and s.get('minLength',0)<=len(v)<=s.get('maxLength',4096),'schema_string')
  try:encoded=v.encode('utf-8')
  except UnicodeError:raise Reject('string_encoding') from None
  require(len(encoded)<=4096 and '\0' not in v,'string_bytes')
  if 'pattern' in s:require(re.fullmatch(s['pattern'],v) is not None,'schema_pattern')
  if s.get('format')=='date-time':
   require(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|\+00:00)',v) is not None,'timestamp_utc')
   try:datetime.datetime.fromisoformat(v.replace('Z','+00:00'))
   except ValueError:raise Reject('timestamp_invalid') from None
 elif t=='integer':require(type(v) is int and s.get('minimum',0)<=v<=s.get('maximum',2**64-1),'schema_integer')
 elif t is not None:raise Reject('unsupported_trusted_schema')

def path_parts(name):
 require(type(name) is str and name and len(name.encode('utf-8'))<=4096,'relative_path')
 parts=name.split('/');require(len(parts)<=32 and all(p not in ('','.','..','.git') and '\0' not in p and not any(ord(c)<32 or ord(c)==127 for c in p) for p in parts),'relative_path');return parts

def validate(raw,schema,*,expected_digest,expected_operation,approved_reference_digest,approved_policy_digest):
 require(sha(raw)==expected_digest,'attestation_digest');data=parse(raw);schema_check(data,schema)
 require(data['operation_id']==expected_operation,'operation_binding')
 require(data['authority']['approved_reference_bundle_sha256']==approved_reference_digest,'reference_authority')
 require(data['policy']['approved_policy_sha256']==approved_policy_digest,'policy_authority')
 rows=data['records'];names=[];total=0;links=0
 for row in rows:
  name=row['path'];parts=path_parts(name);names.append(name);total+=row['size_bytes']
  if row['kind']=='symlink':
   links+=1;target=row['target_utf8'];b=target.encode('utf-8');require(len(b)==row['size_bytes'] and sha(b)==row['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==row['git_blob_oid'],'link_content_binding')
   require(not any(ord(c)<32 or ord(c)==127 for c in target),'link_text')
 require(links<=8 and total<=512*1024*1024,'reference_budget')
 require(names==sorted(names,key=lambda s:s.encode('utf-8')) and len(names)==len(set(names)),'record_order')
 allnames=set(names)
 for n in names:
  parts=n.split('/');require(all('/'.join(parts[:i]) not in allnames for i in range(1,len(parts))),'record_ancestor')
 ref=data['reference'];require(ref['record_count']==len(rows) and ref['expected_content_bytes']==total and ref['record_table_sha256']==sha(canonical(rows)),'reference_table_binding')
 # The entire reference identity/records is authenticated by a separately approved
 # digest. A field inside the attestation cannot approve itself.
 require(sha(canonical({'reference':ref,'records':rows,'release_reference':data['release_reference']}))==approved_reference_digest,'reference_bundle_binding')
 return data

@dataclass(frozen=True)
class Limits:
 content:int=1024*1024*1024
 metadata:int=128*1024*1024
 directories:int=8192
 namespace:int=65536
 records:int=16384
 file:int=32*1024*1024
 depth:int=32
 fds:int=64
 seconds:float=90
 final_pass_seconds:float=40

class Budget:
 def __init__(self,limits=Limits()):
  require(not hasattr(self,'_counts'),'budget_reset');self._limits=limits;self.start=time.monotonic();self.cpu=time.process_time();self._counts={k:0 for k in ('content','metadata','directories','namespace','fds')};self.peak_fds=0;self.failed=False
 @property
 def limits(self):return self._limits
 @property
 def used(self):return MappingProxyType(self._counts)
 def check(self):
  require(not self.failed,'budget_poisoned')
  if time.monotonic()-self.start>self.limits.seconds or time.process_time()-self.cpu>60:self.failed=True;raise Reject('duration_budget')
 def charge(self,key,n):
  self.check();require(type(n) is int and n>=0,'budget_charge')
  if self.used[key]+n>getattr(self.limits,key):self.failed=True;raise Reject(key+'_budget')
  self._counts[key]+=n
 def st(self):self.charge('metadata',512)
 def open(self,name,flags,mode=0o600,*,dir_fd=None):
  self.charge('fds',1);self.peak_fds=max(self.peak_fds,self.used['fds'])
  try:return os.open(name,flags|os.O_CLOEXEC,mode,dir_fd=dir_fd)
  except BaseException:self._counts['fds']-=1;raise
 def close(self,fd):os.close(fd);self._counts['fds']-=1
 def mount(self,fd):
  # proc fdinfo is kernel data. Read and charge globally; require a mount ID.
  f=self.open('/proc/self/fdinfo/'+str(fd),os.O_RDONLY|os.O_NOFOLLOW)
  try:
   self.charge('metadata',4096);raw=os.read(f,4096);require(len(raw)<4096,'mount_metadata_bound')
  finally:self.close(f)
  match=re.search(rb'^mnt_id:\s*(\d+)$',raw,re.M);require(match is not None,'mount_identity');return int(match[1])
 def sig(self,fd):self.st();return signature(os.fstat(fd))

D=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
F=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK

def open_root(path,budget):
 require(type(path) is str and path.startswith('/') and os.path.normpath(path)==path and not path.startswith('//'),'root_path')
 lineage=[];fd=budget.open('/',D);lineage.append((None,None,fd,budget.sig(fd)))
 try:
  for name in path.split('/')[1:]:
   child=budget.open(name,D,dir_fd=fd)
   try:s=budget.sig(child);budget.st();require(signature(os.stat(name,dir_fd=fd,follow_symlinks=False))==s,'root_substitution')
   except BaseException:budget.close(child);raise
   lineage.append((fd,name,child,s));fd=child
  return lineage
 except BaseException:
  for _,_,f,_ in reversed(lineage):budget.close(f)
  raise

def check_lineage(lineage,budget):
 for parent,name,fd,s in lineage:
  # Directory mtime may change due unrelated mutable files, but replacement must reject.
  now=budget.sig(fd);require(now[:5]==s[:5],'directory_identity')
  if parent is not None:budget.st();require(signature(os.stat(name,dir_fd=parent,follow_symlinks=False))[:5]==s[:5],'directory_replaced')

class Verifier:
 """One bounded two-pass session. No pathname is accepted as code or executed."""
 def __init__(self,root,rows,*,link_policy,excluded_subtrees=(),budget=None,hook=None,expected_location=None,data_link_policy=None):
  self.root=root;self.expected_location=expected_location;self.rows=rows;self.links=dict(link_policy);self.exclusions=frozenset(excluded_subtrees);self.b=budget;require(budget is not None and hasattr(budget,'operation_id') and budget._lease is not None,'operation_session_required');self.hook=hook or (lambda phase,name:None);self.failed=False;self.ran=False
  require(0<len(rows)<=self.b.limits.records,'record_budget');self.byname={r['path']:r for r in rows};require(len(self.byname)==len(rows),'duplicate_record')
  for name in self.byname:path_parts(name)
  require(not any(n==x or n.startswith(x+'/') for n in self.byname for x in self.exclusions),'tracked_exclusion')
  for x in self.exclusions:path_parts(x)
  require({r['path']:r['target_utf8'] for r in rows if r['kind']=='symlink'}==self.links,'link_policy_exact')
  require(data_link_policy is None or type(data_link_policy) is dict and data_link_policy=={'venv/lib64':'lib'},'data_link_policy_exact')
  self.data_links={} if data_link_policy is None else dict(data_link_policy)
  require(not any(p in self.byname or any(n.startswith(p+'/') or p.startswith(n+'/') for n in self.byname) for p in self.data_links),'data_link_tracked_overlap')
  require(not any(p==x or p.startswith(x+'/') for p in self.data_links for x in self.exclusions),'data_link_excluded')
 def _data_leaf(self,parent,name,path,mount):
  b=self.b;b.charge('symlinks',1);b.st();before=os.stat(name,dir_fd=parent,follow_symlinks=False)
  require(stat.S_ISLNK(before.st_mode) and before.st_dev==os.fstat(parent).st_dev and(before.st_uid,before.st_gid)==(996,987) and before.st_nlink==1 and before.st_size<=4096,'data_link_identity')
  b.charge('metadata',4096);raw=os.readlink(os.fsencode(name),dir_fd=parent);require(raw==self.data_links[path].encode(),'data_link_target');self.hook('data_link_observed',path);b.st();require(signature(os.stat(name,dir_fd=parent,follow_symlinks=False))==signature(before),'data_link_replaced')
  return(signature(before),raw)

 def _file(self,parent,name,row,mount):
  b=self.b;b.charge('tracked',1);b.st();before=os.stat(name,dir_fd=parent,follow_symlinks=False);self.hook('before_file',row['path'])
  if row['kind']=='symlink':
   b.charge('symlinks',1);require(stat.S_ISLNK(before.st_mode),'expected_symlink');require(before.st_size<=4096,'link_size');b.charge('metadata',4096);raw=os.readlink(os.fsencode(name),dir_fd=parent)
   require(raw==row['target_utf8'].encode('utf-8'),'link_target')
  else:
   require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==row['size_bytes'] and before.st_size<=b.limits.file,'file_type_size')
   fd=b.open(name,F,dir_fd=parent)
   try:
    require(b.sig(fd)==signature(before) and b.mount(fd)==mount,'opened_file_identity');h=hashlib.sha256();g=hashlib.sha1(b'blob '+str(before.st_size).encode()+b'\0');total=0
    while total<before.st_size:
     want=min(65536,before.st_size-total);b.charge('content',want);part=os.read(fd,want);require(len(part)>0,'file_truncated');total+=len(part);h.update(part);g.update(part);self.hook('file_chunk',row['path'])
    # Stat detects growth; exact expected length prevents unbounded reads.
    require(h.hexdigest()==row['sha256'] and g.hexdigest()==row['git_blob_oid'],'file_content');require(bool(before.st_mode&0o111)==(row['git_mode']=='100755'),'file_git_mode');require(b.sig(fd)==signature(before),'file_mutated')
   finally:b.close(fd)
   raw=None
  if raw is not None:require(len(raw)==row['size_bytes'] and sha(raw)==row['sha256'] and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob_oid'],'link_hash')
  self.hook('after_file',row['path']);b.st();require(signature(os.stat(name,dir_fd=parent,follow_symlinks=False))==signature(before),'leaf_substitution');return signature(before)
 def _walk(self,fd,prefix,mount,phase,seen,identities,depth=0):
  b=self.b;require(depth<=b.limits.depth,'depth_budget');b.charge('directories',1);start=b.sig(fd);require(b.mount(fd)==mount,'mount_transition')
  # scandir streams entries; never materialize an unbounded directory listing.
  names=set()
  b.charge('fds',1);b.peak_fds=max(b.peak_fds,b.used['fds'])
  try:
   self._entries(fd,prefix,mount,phase,seen,identities,depth,names)
  finally:b._counts['fds']-=1
  b.st();require(signature(os.fstat(fd))==start,'namespace_mutated');self.hook('after_directory',prefix)
  identities['directory:'+prefix]=(start,tuple(sorted(names)))
 def _entries(self,fd,prefix,mount,phase,seen,identities,depth,names):
  b=self.b
  with os.scandir(fd) as stream:
   for e in stream:
    b.charge('namespace',1);n=e.name;require(n not in names,'namespace_duplicate');names.add(n);b.charge('metadata',len(os.fsencode(n))+32);p=n if not prefix else prefix+'/'+n;self.hook('namespace_entry',p)
    if p=='.git':
     b.st();require(stat.S_ISDIR(os.stat(n,dir_fd=fd,follow_symlinks=False).st_mode),'git_layout_object');continue # never opened, interpreted or executed
    if p in self.exclusions:
     b.st();s=os.stat(n,dir_fd=fd,follow_symlinks=False);require(stat.S_ISDIR(s.st_mode),'exclusion_substitution');continue
    b.st();s=os.stat(n,dir_fd=fd,follow_symlinks=False)
    if stat.S_ISDIR(s.st_mode):
     path_parts(p);child=b.open(n,D,dir_fd=fd)
     try:
      require(b.sig(child)==signature(s),'directory_substitution');self._walk(child,p,mount,phase,seen,identities,depth+1);b.st();require(signature(os.stat(n,dir_fd=fd,follow_symlinks=False))==signature(s),'directory_changed')
     finally:b.close(child)
    elif p in self.byname:
     seen.add(p);identities[p]=self._file(fd,n,self.byname[p],mount)
    elif p in self.data_links:
     identities['data-only:'+p]=self._data_leaf(fd,n,p,mount)
    else:require(not stat.S_ISLNK(s.st_mode) and stat.S_ISREG(s.st_mode),'unexpected_namespace_object')
 def verify(self):
  require(not self.failed and not self.ran,'verification_single_use');self.ran=True;lineage=[]
  try:
   lineage=open_root(self.root,self.b);fd=lineage[-1][2]
   if self.expected_location is not None:self.expected_location.declared(self.root);self.expected_location.lineage(lineage,self.b)
   mount=self.b.mount(fd);proof=None;last_start=None
   for phase in ('pass1','pass2'):
    self.hook('pass_start',phase);started=time.monotonic();seen=set();current={};self._walk(fd,'',mount,phase,seen,current);require(seen==set(self.byname),'tracked_namespace_missing');require(all('data-only:'+p in current for p in self.data_links),'data_link_missing');check_lineage(lineage,self.b)
    if self.expected_location is not None:self.expected_location.lineage(lineage,self.b)
    if proof is not None:require(current==proof,'between_pass_mutation');require(time.monotonic()-started<=self.b.limits.final_pass_seconds,'final_pass_duration')
    proof=current;last_start=started;self.hook('pass_end',phase)
   self.b.check();return {'status':'VERIFIED_NONATOMIC','records':len(seen),'data_only_links':len(self.data_links),'observed_since_monotonic':last_start,'atomic_consistency':False,'used':dict(self.b.used),'peak_fds':self.b.peak_fds}
  except BaseException:self.failed=True;raise
  finally:
   for _,_,fd,_ in reversed(lineage):self.b.close(fd)

def trusted_directory(fd,*,uid=0,gid=0):
 s=os.fstat(fd);require(not any(x in os.listxattr(fd) for x in ('system.posix_acl_access','system.posix_acl_default')),'authority_acl');require(stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid)==(uid,gid) and stat.S_IMODE(s.st_mode)==0o700,'authority_directory');return s

def readonly_bytes(fd,budget,*,uid=0,gid=0):
 require(hasattr(budget,'operation_id'),'operation_budget_required');flags=fcntl.fcntl(fd,fcntl.F_GETFL);require(flags&os.O_ACCMODE==os.O_RDONLY and not flags&getattr(os,'O_PATH',0),'readonly_descriptor');s=os.fstat(fd);budget.st();require(stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid)==(uid,gid) and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_size<=8*1024*1024,'authority_file')
 raw=bytearray();offset=0
 while offset<s.st_size:
  n=min(65536,s.st_size-offset);budget.charge('metadata',n);part=os.pread(fd,n,offset);require(part,'authority_truncated');raw.extend(part);offset+=len(part)
 budget.st();require(signature(os.fstat(fd))==signature(s),'authority_mutated');return bytes(raw),signature(s)

def rename_noreplace(parent,source,target):
 libc=ctypes.CDLL(None,use_errno=True);func=getattr(libc,'renameat2',None);require(func is not None,'renameat2_required');func.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];func.restype=ctypes.c_int
 if func(parent,os.fsencode(source),parent,os.fsencode(target),1)!=0:raise OSError(ctypes.get_errno(),'exclusive publication failed')

def _publish_at_trusted_fd(parent,operation,raw,*,budget,uid=0,gid=0,hook=None):
 """Caller supplies an already authenticated private authority-root descriptor.
 It must also authenticate every ancestor, mount and ACL before calling. No CLI.
 """
 budget.charge('metadata',len(raw));budget.st();require(re.fullmatch('[0-9a-f]{32}',operation) is not None,'operation_id');trusted_directory(parent,uid=uid,gid=gid);require(len(raw)<=8*1024*1024,'authority_size');document=parse(raw);require(type(document) is dict and document.get('operation_id')==operation and document.get('format')=='sysethic-deployment-attestation-v1','publication_operation_binding')
 hook=hook or (lambda stage:None);stage=operation+'.building';os.mkdir(stage,0o700,dir_fd=parent);d=budget.open(stage,D,dir_fd=parent)
 try:
  budget.st();budget.charge('metadata',4096);trusted_directory(d,uid=uid,gid=gid);f=budget.open('attestation.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=d)
  try:
   remain=memoryview(raw)
   while remain:n=os.write(f,remain);require(n>0,'publication_short_write');remain=remain[n:]
   os.fsync(f);hook('file_fsync')
  finally:budget.close(f)
  os.fsync(d);hook('directory_fsync');rename_noreplace(parent,stage,operation);hook('rename');os.fsync(parent);hook('parent_fsync')
  published=budget.open(operation,D,dir_fd=parent)
  try:
   budget.st();budget.st();require(signature(os.fstat(published))==signature(os.fstat(d)),'publication_directory_replaced');f=budget.open('attestation.json',F|os.O_CLOEXEC,dir_fd=published)
   try:got,s=readonly_bytes(f,budget,uid=uid,gid=gid);require(got==raw,'publication_bytes')
   finally:budget.close(f)
  finally:budget.close(published)
  return {'sha256':sha(raw),'operation_id':operation,'durable_publication_observed':True}
 finally:budget.close(d)

# V1 arbitrary-callback delivery API removed; use the fixed r2 workflow.
