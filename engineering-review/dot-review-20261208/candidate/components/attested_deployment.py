"""Root-attested deployment reader: Git metadata is data, never execution authority.
No Git subprocess, configuration, hooks, imports or environment discovery.
"""
import hashlib,json,os,re,stat,struct,time
from pathlib import Path
import inventory_reader as paths
FORMAT='sysethic-root-deployment-attestation-v1'
COMMIT='a9e4ed59ae91d9964e5a5d1d7f8a2c44536222cb'
ATTESTATION_SHA256='PENDING_AUTHENTICATED_ATTESTATION'
STAGING='/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-metadata-r4-20261117'
ROOT_ATTESTATION=STAGING+'/deployment-attestation.json'
CREDENTIAL_ATTESTATION='/run/credentials/saaoe-qualification-capture.service/deployment.json'
MAX_RECORDS=4096;MAX_FILE=16*1024*1024;MAX_TOTAL=256*1024*1024;MAX_ATTESTATION=2*1024*1024;MAX_INDEX=16*1024*1024;MAX_DEPTH=32;MAX_SECONDS=20
class DeploymentError(RuntimeError):pass
def need(ok,code):
 if not ok:raise DeploymentError(code)
def sha(data):return hashlib.sha256(data).hexdigest()
def oid(data):return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
def component(value):return isinstance(value,str) and value not in {'','.','..'} and '/' not in value and '\x00' not in value
def safe_path(value):
 need(isinstance(value,str) and value and not value.startswith('/') and os.path.normpath(value)==value and len(value.encode())<=4096 and len(value.split('/'))<=MAX_DEPTH and all(component(x) and x!='.git' for x in value.split('/')),'attested_path_invalid');return value

def no_duplicates(pairs):
 result={}
 for key,value in pairs:need(key not in result,'attestation_duplicate_key');result[key]=value
 return result
def validate(data,expected_commit=COMMIT):
 need(type(data) is dict and set(data)=={'format','deployment_path','deployment_commit','commit_object_sha256','tree_oid','records','authority','untrusted_git_metadata_authorizes_nothing'},'attestation_schema')
 need(data['format']==FORMAT and data['deployment_commit']==expected_commit and re.fullmatch('[a-f0-9]{40}',expected_commit) is not None,'attestation_commit_binding');need(data['deployment_path']=='/opt/saaoe' and data['authority']=='approved_root_pinned_commit_verified_object_chain' and data['untrusted_git_metadata_authorizes_nothing'] is True,'attestation_authority')
 need(isinstance(data['commit_object_sha256'],str) and re.fullmatch('[a-f0-9]{64}',data['commit_object_sha256']) and isinstance(data['tree_oid'],str) and re.fullmatch('[a-f0-9]{40}',data['tree_oid']),'attestation_object_identity')
 records=data['records'];need(type(records) is list and 0<len(records)<=MAX_RECORDS,'attestation_record_budget');names=[];total=0
 for row in records:
  need(type(row) is dict and set(row)=={'path','mode','git_blob_oid','size','sha256'},'attestation_record_schema');names.append(safe_path(row['path']));need(row['mode'] in {'100644','100755'} and type(row['size']) is int and 0<=row['size']<=MAX_FILE,'attestation_record_mode_or_size');total+=row['size'];need(total<=MAX_TOTAL,'attestation_total_size')
  need(isinstance(row['sha256'],str) and re.fullmatch('[a-f0-9]{64}',row['sha256']) and isinstance(row['git_blob_oid'],str) and re.fullmatch('[a-f0-9]{40}',row['git_blob_oid']),'attestation_record_hash')
 need(names==sorted(names) and len(set(names))==len(names),'attestation_order_or_duplicate');return data

def open_dir(path):
 # Held descriptors and no-follow at every component. Mount validation for
 # worktree/Git data is supplied by paths.same; credentials use hash authority.
 need(isinstance(path,str) and path.startswith('/') and os.path.normpath(path)==path and not path.startswith('//'),'canonical_path')
 fd=os.open('/',paths.FLAGS)
 try:
  for name in Path(path).parts[1:]:
   child=os.open(name,paths.FLAGS,dir_fd=fd)
   try:
    a=os.stat(name,dir_fd=fd,follow_symlinks=False);b=os.fstat(child);need((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and not stat.S_ISLNK(a.st_mode),'directory_substitution')
   except BaseException:os.close(child);raise
   os.close(fd);fd=child
  return fd
 except BaseException:os.close(fd);raise

def read_data(fd,name,limit,*,mount_check=True):
 need(component(name),'single_component');f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
 try:
  before=os.fstat(f);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=limit,'untrusted_data_type_or_size');need(before.st_uid in {0,996,os.geteuid()},'untrusted_data_owner')
  if mount_check:paths.same(fd,name,f)
  raw=b''
  while True:
   part=os.read(f,min(65536,limit+1-len(raw)))
   if not part:break
   raw+=part;need(len(raw)<=limit,'untrusted_data_size')
  sig=paths.signature(before);need(sig==paths.signature(os.fstat(f))==paths.signature(os.stat(name,dir_fd=fd,follow_symlinks=False)),'untrusted_data_changed');return raw,sig
 finally:os.close(f)

def load_attestation(path,expected_hash=ATTESTATION_SHA256,*,root_owned=False):
 need(isinstance(expected_hash,str) and re.fullmatch('[a-f0-9]{64}',expected_hash),'attestation_pin_unavailable');p=Path(path);fd=open_dir(str(p.parent))
 try:
  raw,sig=read_data(fd,p.name,MAX_ATTESTATION,mount_check=False)
  if root_owned:need(sig[3:5]==(0,0) and stat.S_IMODE(sig[2])==0o600,'root_attestation_metadata')
  need(sha(raw)==expected_hash,'attestation_hash_changed')
 finally:os.close(fd)
 try:data=json.loads(raw.decode('utf-8'),object_pairs_hook=no_duplicates)
 except (UnicodeDecodeError,ValueError,RecursionError):raise DeploymentError('attestation_json_invalid') from None
 return validate(data)

def parse_index(raw):
 need(isinstance(raw,bytes) and 32<=len(raw)<=MAX_INDEX and raw[:4]==b'DIRC','index_header');need(hashlib.sha1(raw[:-20]).digest()==raw[-20:],'index_checksum');version,count=struct.unpack('>II',raw[4:12]);need(version in {2,3} and count<=MAX_RECORDS,'index_version_or_count');pos=12;entries={}
 for _ in range(count):
  start=pos;need(pos+62<=len(raw)-20,'index_truncated');mode=struct.unpack('>I',raw[pos+24:pos+28])[0];blob=raw[pos+40:pos+60].hex();flags=struct.unpack('>H',raw[pos+60:pos+62])[0];pos+=62;need((flags&0x3000)==0 and mode in {0o100644,0o100755},'index_stage_or_type')
  if flags&0x4000:
   need(version==3 and pos+2<=len(raw)-20,'index_extended_header');extended=struct.unpack('>H',raw[pos:pos+2])[0];pos+=2;need(extended&~0x4000==0,'index_extended_flags_unsupported')
  end=raw.find(b'\0',pos,min(pos+4097,len(raw)-20));need(end>=pos,'index_path_boundary')
  try:name=raw[pos:end].decode('utf-8','strict')
  except UnicodeDecodeError:raise DeploymentError('index_path_encoding') from None
  safe_path(name);length=flags&0xfff;need(length==min(len(raw[pos:end]),0xfff),'index_name_length');need(name not in entries,'index_duplicate');entries[name]=(format(mode,'o'),blob);pos=start+((end-start+1+7)//8)*8;need(pos<=len(raw)-20 and not any(raw[end:pos]),'index_padding')
 need(list(entries)==sorted(entries),'index_order')
 while pos<len(raw)-20:
  need(pos+8<=len(raw)-20,'index_extension_truncated');signature=raw[pos:pos+4];length=struct.unpack('>I',raw[pos+4:pos+8])[0];pos+=8;need(65<=signature[0]<=90 and length<=1024*1024 and pos+length<=len(raw)-20,'index_required_extension_unsupported');pos+=length
 need(pos==len(raw)-20,'index_trailing');return entries

class Deployment:
 def __init__(self,repo,attestation,*,expected_commit=COMMIT,uid=996,gid=987):
  self.attestation=validate(attestation,expected_commit);self.repo=str(Path(repo));self.uid=uid;self.gid=gid;self.rows={r['path']:r for r in self.attestation['records']};self.by_oid={r['git_blob_oid']:r for r in self.rows.values()};self.fd=None;self.git=None
  try:
   self.fd=paths.open_directory(self.repo);paths.safe_directory(self.fd,uid,gid);self.git=os.open('.git',paths.FLAGS,dir_fd=self.fd);paths.same(self.fd,'.git',self.git)
   # .git ownership/mode confers no authority. Only bounded no-follow data reads;
   # all accepted identities/content are compared to the root-controlled anchor.
  except BaseException:self.close();raise
 def close(self):
  for name in ['git','fd']:
   value=getattr(self,name,None)
   if value is not None:os.close(value);setattr(self,name,None)
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
 def deadline(self):need(time.monotonic()<=self.end,'deployment_deadline')
 def head(self):
  raw,_=read_data(self.git,'HEAD',4096)
  if raw.startswith(b'ref: '):
   try:reference=raw[5:].decode().strip()
   except UnicodeDecodeError:raise DeploymentError('head_encoding') from None
   need(re.fullmatch(r'refs/heads/[A-Za-z0-9._/-]{1,200}',reference) is not None and all(component(x) for x in reference.split('/')),'head_ref_path');fd=os.dup(self.git)
   try:
    for part in reference.split('/')[:-1]:child=os.open(part,paths.FLAGS,dir_fd=fd);paths.same(fd,part,child);os.close(fd);fd=child
    try:raw,_=read_data(fd,reference.split('/')[-1],4096)
    except FileNotFoundError:
     packed,_=read_data(self.git,'packed-refs',1024*1024);rows=[]
     for line in packed.splitlines():
      if not line or line.startswith((b'#',b'^')):continue
      pair=line.split(b' ');need(len(pair)==2,'packed_ref_syntax')
      if pair[1]==reference.encode():rows.append(pair[0])
     need(len(rows)==1,'packed_ref_missing_or_duplicate');raw=rows[0]+b'\n'
   finally:os.close(fd)
  need(raw.strip()==self.attestation['deployment_commit'].encode() and raw.count(b'\n')<=1,'deployment_head_mismatch');return self.attestation['deployment_commit']
 def read_path(self,name):
  row=self.rows[name];fd=os.dup(self.fd)
  try:
   for part in name.split('/')[:-1]:child=os.open(part,paths.FLAGS,dir_fd=fd);paths.same(fd,part,child);os.close(fd);fd=child
   raw,sig=read_data(fd,name.split('/')[-1],MAX_FILE);need(len(raw)==row['size'] and sha(raw)==row['sha256'] and oid(raw)==row['git_blob_oid'] and bool(sig[2]&0o111)==(row['mode']=='100755'),'tracked_content_or_mode_changed');return raw,sig
  finally:os.close(fd)
 def clean(self):
  self.end=time.monotonic()+MAX_SECONDS;self.head();before,index_sig=read_data(self.git,'index',MAX_INDEX);need(parse_index(before)=={p:(r['mode'],r['git_blob_oid']) for p,r in self.rows.items()},'index_attestation_mismatch');proof=[]
  for name in self.rows:self.deadline();_,sig=self.read_path(name);proof.append((name,sig))
  for name,sig in proof:
   self.deadline();fd=os.dup(self.fd)
   try:
    for part in name.split('/')[:-1]:child=os.open(part,paths.FLAGS,dir_fd=fd);paths.same(fd,part,child);os.close(fd);fd=child
    need(paths.signature(os.stat(name.split('/')[-1],dir_fd=fd,follow_symlinks=False))==sig,'tracked_identity_changed')
   finally:os.close(fd)
  after,again=read_data(self.git,'index',MAX_INDEX);need(before==after and index_sig==again,'index_changed_during_inspection');self.head();paths.same(self.fd,'.git',self.git);other=paths.open_directory(self.repo)
  try:need(paths.signature(os.fstat(other))[:2]==paths.signature(os.fstat(self.fd))[:2],'deployment_directory_substitution')
  finally:os.close(other)
  self.deadline();return True
 def run(self,args):
  if args==['rev-parse','HEAD']:return (self.head()+'\n').encode()
  if args==['status','--porcelain','--untracked-files=no']:self.clean();return b''
  if len(args)==3 and args[:2]==['ls-tree','-rz']:
   need(args[2]==self.attestation['deployment_commit'],'tree_commit_mismatch');return b''.join((r['mode']+' blob '+r['git_blob_oid']+'\t'+p).encode()+b'\0' for p,r in self.rows.items())
  if len(args)==3 and args[:2]==['cat-file','blob']:
   need(args[2] in self.by_oid,'blob_not_attested');return self.read_path(self.by_oid[args[2]]['path'])[0]
  raise DeploymentError('attested_command_not_allowed')
