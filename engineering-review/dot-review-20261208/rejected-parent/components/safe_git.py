"""Bounded read-only Git object access and raw tracked-tree verification.

No Git status/diff/filter operation runs. Repository configuration cannot select
executable integrations. Unsupported layouts fail closed; no repository writes.
"""
import fcntl,hashlib,json,os,re,selectors,stat,subprocess,sys,time
from pathlib import Path
import inventory_reader as paths
GIT='/usr/bin/git';GIT_SHA256='2aec6b5c6b431d8d8dee3ef02158dc01547392f57c6255a27c6d77ecacd2308a'
MAX_OUTPUT=16*1024*1024;MAX_TOTAL=256*1024*1024;MAX_TRACKED=4096;MAX_DEPTH=32
MAX_REF_DIRECTORIES=512;MAX_REF_ENTRIES=4096;MAX_REF_BYTES=1024*1024;MAX_REF_SECONDS=5
MAX_SESSION_SECONDS=60;MAX_COMMANDS=8192
class GitError(RuntimeError):pass
def require(ok,code):
 if not ok:raise GitError(code)
def check_binary():
 p=Path(GIT);require(str(p)=='/usr/bin/git','git_path')
 for value in [p,*p.parents,Path('/usr/lib/git-core')]:
  s=value.lstat();require(not value.is_symlink() and s.st_uid==s.st_gid==0 and not s.st_mode&0o022,'git_binary_or_parent_trust')
 require(stat.S_ISREG(p.stat().st_mode) and p.stat().st_mode&0o111 and hashlib.sha256(p.read_bytes()).hexdigest()==GIT_SHA256,'git_binary_hash');return GIT_SHA256

def environment():
 # Never inherit GIT_CONFIG_*, executable helpers, alternate objects or credentials.
 return {'PATH':'/usr/bin:/bin','HOME':'/nonexistent','XDG_CONFIG_HOME':'/nonexistent','LANG':'C.UTF-8','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_SYSTEM':'/dev/null','GIT_CONFIG_GLOBAL':'/dev/null','GIT_OPTIONAL_LOCKS':'0','GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_ALLOW_PROTOCOL':'','GIT_PROTOCOL_FROM_USER':'0','GIT_TERMINAL_PROMPT':'0','GIT_ASKPASS':'/bin/false','SSH_ASKPASS':'/bin/false','GIT_SSH_COMMAND':'/bin/false','GIT_PAGER':'/bin/false','GIT_EXEC_PATH':'/usr/lib/git-core','GIT_ATTR_NOSYSTEM':'1','GIT_LITERAL_PATHSPECS':'1'}

def native(args,fds=(),timeout=10):
 process=subprocess.Popen([GIT,'--no-pager','--no-optional-locks','--no-replace-objects',*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=environment(),cwd='/',pass_fds=tuple(fds));selector=selectors.DefaultSelector();out=[];total=0;err=0;deadline=time.monotonic()+timeout
 try:
  selector.register(process.stdout,selectors.EVENT_READ);selector.register(process.stderr,selectors.EVENT_READ)
  while selector.get_map():
   remaining=deadline-time.monotonic();require(remaining>0,'git_timeout');ready=selector.select(remaining);require(bool(ready),'git_timeout')
   for key,_ in ready:
    data=os.read(key.fileobj.fileno(),65536)
    if not data:selector.unregister(key.fileobj);continue
    if key.fileobj is process.stdout:total+=len(data);require(total<=MAX_OUTPUT,'git_output_limit');out.append(data)
    else:err+=len(data);require(err<=65536,'git_stderr_limit')
  require(process.wait(timeout=max(.01,min(2,deadline-time.monotonic())))==0,'git_command_failed');return b''.join(out)
 finally:
  selector.close()
  for stream in [process.stdout,process.stderr]:stream.close()
  if process.poll() is None:
   process.kill()
   try:process.wait(timeout=2)
   except subprocess.TimeoutExpired:raise GitError('git_cleanup_uncertain') from None

def object_hash(kind,data):return hashlib.sha1(kind.encode()+b' '+str(len(data)).encode()+b'\0'+data).hexdigest()
def path_parts(raw):
 try:value=raw.decode('utf-8','strict')
 except UnicodeDecodeError:raise GitError('git_path_not_utf8') from None
 require(value and not value.startswith('/') and os.path.normpath(value)==value and not any(x in {'','.','..','.git'} for x in value.split('/')) and len(raw)<=4096,'git_path_unsupported');return value

class Repository:
 def __init__(self,repo):
  check_binary();self.repo=str(Path(repo));self.repo_fd=None;self.git_fd=None;self.total=0;self.trees={};self.session_deadline=time.monotonic()+MAX_SESSION_SECONDS;self.commands=0
  try:
   self.repo_fd=paths.open_directory(self.repo);paths.safe_directory(self.repo_fd,os.geteuid(),os.getegid());self.git_fd=os.open('.git',paths.FLAGS,dir_fd=self.repo_fd);paths.same(self.repo_fd,'.git',self.git_fd);paths.safe_directory(self.git_fd,os.geteuid(),os.getegid());self.baseline=self.layout();self.config(self.baseline['config_bytes'])
  except BaseException:self.close();raise
 def close(self):
  for key in ['git_fd','repo_fd']:
   fd=getattr(self,key,None)
   if fd is not None:os.close(fd);setattr(self,key,None)
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
 def layout(self):
  uid,gid=os.geteuid(),os.getegid();proof={};config=b'';self.ref_budget={'directories':0,'entries':0,'bytes':0,'deadline':time.monotonic()+MAX_REF_SECONDS}
  for name in ['commondir','config.worktree','shallow','index.lock']:
   try:os.stat(name,dir_fd=self.git_fd,follow_symlinks=False)
   except FileNotFoundError:pass
   else:raise GitError('git_repository_layout_unsupported')
  for name,limit in [('config',65536),('HEAD',4096),('index',MAX_OUTPUT),('packed-refs',1024*1024)]:
   try:data,sig=paths.read_file(self.git_fd,name,uid,gid,limit=limit)
   except FileNotFoundError:
    require(name not in {'config','HEAD','index'},'git_required_metadata_missing');continue
   proof[name]=(sig,hashlib.sha256(data).hexdigest())
   if name=='config':config=data
  for folder in ['info','objects/info','objects/pack','refs']:
   parts=folder.split('/');fd=os.dup(self.git_fd)
   try:
    missing=False
    for part in parts:
     try:child=os.open(part,paths.FLAGS,dir_fd=fd)
     except FileNotFoundError:missing=True;break
     paths.same(fd,part,child);os.close(fd);fd=child
    if missing:continue
    entries=paths.names(fd)
    if folder=='info':require('grafts' not in entries and 'attributes' not in entries,'git_info_extensions_unsupported')
    elif folder=='objects/info':require('alternates' not in entries and 'http-alternates' not in entries,'git_alternates_unsupported')
    elif folder=='objects/pack':require(not any(x.endswith('.promisor') for x in entries),'git_promisor_unsupported')
    else:
     require('replace' not in entries,'git_replace_refs_unsupported')
     self.ref_proof(fd,'refs',proof,0)
   finally:os.close(fd)
  return {'proof':proof,'config_bytes':config}
 def ref_proof(self,fd,prefix,proof,depth):
  require(depth<=MAX_DEPTH,'git_ref_depth');budget=self.ref_budget;budget['directories']+=1;require(budget['directories']<=MAX_REF_DIRECTORIES,'git_ref_directory_budget');require(time.monotonic()<=budget['deadline'],'git_ref_deadline');entries=paths.names(fd);budget['entries']+=len(entries);require(budget['entries']<=MAX_REF_ENTRIES,'git_ref_entry_budget');require(time.monotonic()<=budget['deadline'],'git_ref_deadline')
  for name in entries:
   require(time.monotonic()<=budget['deadline'],'git_ref_deadline');require(len(proof)<MAX_TRACKED,'git_ref_count');info=os.stat(name,dir_fd=fd,follow_symlinks=False)
   if stat.S_ISDIR(info.st_mode):
    child=os.open(name,paths.FLAGS,dir_fd=fd)
    try:paths.same(fd,name,child);self.ref_proof(child,prefix+'/'+name,proof,depth+1)
    finally:os.close(child)
   else:
    data,sig=paths.read_file(fd,name,os.geteuid(),os.getegid(),limit=4096);budget['bytes']+=len(data);require(budget['bytes']<=MAX_REF_BYTES,'git_ref_byte_budget');require(time.monotonic()<=budget['deadline'],'git_ref_deadline');proof[prefix+'/'+name]=(sig,hashlib.sha256(data).hexdigest())
 def config(self,data):
  fd=os.memfd_create('qualified-git-config',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
  try:
   remaining=memoryview(data)
   while remaining:
    count=os.write(fd,remaining);require(count>0,'git_config_write');remaining=remaining[count:]
   os.lseek(fd,0,os.SEEK_SET);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
   raw=native(['config','--no-includes','--file','/proc/self/fd/'+str(fd),'--null','--list'],[fd])
  finally:os.close(fd)
  core={'repositoryformatversion','filemode','bare','logallrefupdates','ignorecase','symlinks','autocrlf','safecrlf','eol','precomposeunicode','fsmonitor','untrackedcache','hookspath','pager','worktree','sharedrepository','protecthfs','protectntfs','checkstat','trustctime'};values={}
  for item in raw.split(b'\0'):
   if not item:continue
   key,sep,value=item.partition(b'\n');require(sep and len(key)<=512 and len(value)<=65536,'git_config_shape')
   try:key=key.decode('utf-8');value=value.decode('utf-8')
   except UnicodeDecodeError:raise GitError('git_config_encoding') from None
   allowed=(key.startswith('core.') and key[5:] in core) or (key.startswith('remote.') and key.rsplit('.',1)[-1] in {'url','fetch'}) or (key.startswith('branch.') and key.rsplit('.',1)[-1] in {'remote','merge','rebase','description'}) or key in {'user.name','user.email'}
   require(allowed,'git_configuration_unsupported');values[key]=value
  require(values.get('core.repositoryformatversion')=='0' and values.get('core.bare')=='false','git_repository_format_unsupported')
  if 'core.worktree' in values:require(values['core.worktree']==self.repo,'git_worktree_configuration_unsupported')
 def context(self):
  require(time.monotonic()<=self.session_deadline,'git_session_deadline')
  paths.same(self.repo_fd,'.git',self.git_fd);other=paths.open_directory(self.repo)
  try:require(paths.signature(os.fstat(other))[:2]==paths.signature(os.fstat(self.repo_fd))[:2],'git_worktree_substitution')
  finally:os.close(other)
  require(self.layout()==self.baseline,'git_repository_changed')
 def command(self,args):
  self.commands+=1;require(self.commands<=MAX_COMMANDS,'git_command_budget');self.context();override=['-c','core.fsmonitor=false','-c','core.hooksPath=/dev/null','-c','core.untrackedCache=false','-c','core.pager=false','-c','core.attributesFile=/dev/null','-c','core.alternateRefsCommand=/bin/false','-c','credential.helper=','-c','core.sshCommand=/bin/false','-c','protocol.allow=never']
  raw=native([*override,'-C','/proc/self/fd/'+str(self.repo_fd),'--git-dir=/proc/self/fd/'+str(self.git_fd),'--work-tree=/proc/self/fd/'+str(self.repo_fd),*args],[self.repo_fd,self.git_fd]);self.total+=len(raw);require(self.total<=MAX_TOTAL,'git_total_output_limit');self.context();return raw
 def head(self):
  raw=self.command(['rev-parse','--verify','HEAD^{commit}']).strip();require(re.fullmatch(b'[a-f0-9]{40}',raw) is not None,'git_head_invalid');return raw.decode()
 def obj(self,kind,oid):
  require(kind in {'commit','tree','blob'} and isinstance(oid,str) and re.fullmatch('[a-f0-9]{40}',oid) is not None,'git_object_request');raw=self.command(['cat-file',kind,oid]);require(object_hash(kind,raw)==oid,'git_object_hash_mismatch');return raw
 def tree(self,commit):
  if commit in self.trees:return self.trees[commit]
  data=self.obj('commit',commit);first=data.split(b'\n',1)[0];require(re.fullmatch(b'tree [a-f0-9]{40}',first) is not None,'git_commit_tree');result=[]
  def walk(oid,prefix,depth):
   require(depth<=MAX_DEPTH,'git_tree_depth');raw=self.obj('tree',oid);offset=0
   while offset<len(raw):
    space=raw.find(b' ',offset);end=raw.find(b'\0',space+1);require(space>offset and end>space+1 and end+21<=len(raw),'git_tree_encoding');mode=raw[offset:space];name=raw[space+1:end];require(b'/' not in name,'git_tree_component');path=path_parts(prefix+name);child=raw[end+1:end+21].hex();offset=end+21
    if mode==b'40000':walk(child,path.encode()+b'/',depth+1)
    else:require(mode in {b'100644',b'100755'},'git_tracked_type_unsupported');require(len(result)<MAX_TRACKED,'git_tracked_count');result.append((mode.decode(),child,path))
  walk(first[5:].decode(),b'',0);require(len({x[2] for x in result})==len(result),'git_duplicate_paths');self.trees[commit]=result;return result
 def clean(self):
  head=self.head();entries=self.tree(head);index={}
  for row in self.command(['ls-files','--stage','-z']).split(b'\0'):
   if not row:continue
   meta,sep,path=row.partition(b'\t');parts=meta.split();require(sep and len(parts)==3 and parts[0] in {b'100644',b'100755'} and re.fullmatch(b'[a-f0-9]{40}',parts[1]) is not None,'git_index_shape')
   if parts[2]!=b'0':return False
   name=path_parts(path);require(name not in index and len(index)<MAX_TRACKED,'git_index_count_or_duplicate');index[name]=(parts[0].decode(),parts[1].decode())
  if index!={p:(mode,oid) for mode,oid,p in entries}:return False
  snapshots=[];total=0
  for mode,oid,name in entries:
   parent=os.dup(self.repo_fd)
   try:
    parts=name.split('/')
    for part in parts[:-1]:child=os.open(part,paths.FLAGS,dir_fd=parent);paths.same(parent,part,child);os.close(parent);parent=child
    try:raw,sig=paths.read_file(parent,parts[-1],os.geteuid(),os.getegid(),limit=MAX_OUTPUT)
    except FileNotFoundError:return False
    total+=len(raw);require(total<=MAX_TOTAL,'git_worktree_size_limit')
    if bool(sig[2]&0o111)!=(mode=='100755') or object_hash('blob',raw)!=oid:return False
    snapshots.append((name,sig))
   finally:os.close(parent)
  # Final namespace/stat validation without trusting index assume-unchanged hints.
  for name,sig in snapshots:
   parent=os.dup(self.repo_fd)
   try:
    parts=name.split('/')
    for part in parts[:-1]:child=os.open(part,paths.FLAGS,dir_fd=parent);paths.same(parent,part,child);os.close(parent);parent=child
    require(paths.signature(os.stat(parts[-1],dir_fd=parent,follow_symlinks=False))==sig,'git_worktree_changed_during_read')
   finally:os.close(parent)
  require(self.head()==head,'git_head_changed');self.context();return True
 def run(self,args):
  require(isinstance(args,list) and all(isinstance(x,str) for x in args),'git_request_shape')
  if args==['rev-parse','HEAD']:return (self.head()+'\n').encode()
  if args==['status','--porcelain','--untracked-files=no']:return b'' if self.clean() else b' M [tracked-change]\n'
  if len(args)==3 and args[:2]==['ls-tree','-rz']:
   require(re.fullmatch('[a-f0-9]{40}',args[2]) is not None,'git_commit_id');return b''.join((mode+' blob '+oid+'\t'+name).encode()+b'\0' for mode,oid,name in self.tree(args[2]))
  if len(args)==3 and args[:2]==['cat-file','blob']:return self.obj('blob',args[2])
  raise GitError('git_command_not_allowed')
def main():
 require(sys.flags.isolated and sys.flags.no_site and sys.executable=='/usr/bin/python3.12' and (os.geteuid(),os.getegid())==(996,987),'git_isolated_service_identity');require(len(sys.argv)>=3 and sys.argv[1]=='/opt/saaoe','git_fixed_production_root')
 with Repository(sys.argv[1]) as repo:sys.stdout.buffer.write(repo.run(sys.argv[2:]))
if __name__=='__main__':
 try:main()
 except BaseException as error:
  if isinstance(error,SystemExit):raise
  print('qualified_git_rejected',file=sys.stderr);raise SystemExit(1)
