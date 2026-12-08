"""Offline object-byte reference acquisition. No deployment or attestation writes.
Runs pinned Git only against a disposable store with freshly generated config.
All resulting identities are rehashed against the independently approved commit.
"""
import hashlib,json,os,pathlib,re,resource,select,signal,stat,subprocess,tempfile,time
COMMIT='a9e4ed59ae91d9964e5a5d1d7f8a2c44536222cb'
COMMIT_SHA='3d0a32459e377422cbfc06d3e2a1c88c6a576ede88e5e70ecd912f2dd7e58720'
TREE='49bb2f0aa1e678197e3d359d8abdc3f5ccadcfd6'
GIT_SHA='eb54b535467e0975c1284d4c4d08eea779aeb248a5d34b02e2ee171382e22201'
class ObjectError(RuntimeError):pass
def need(v,c):
 if not v:raise ObjectError(c)
def sig(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
def sha(b):return hashlib.sha256(b).hexdigest()
def acquire(pack_directory,reference_rows):
 deadline=time.monotonic()+120;root=pathlib.Path(pack_directory);st=root.lstat();need(stat.S_ISDIR(st.st_mode) and not root.is_symlink(),'object_pack_root');source=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);copied=0;files={};process=None
 try:
  names=[];entries_seen=0
  with os.scandir(source) as entries:
   for e in entries:
    entries_seen+=1;need(entries_seen<=16,'object_store_count');entry_stat=os.stat(e.name,dir_fd=source,follow_symlinks=False);need(stat.S_ISREG(entry_stat.st_mode) and entry_stat.st_dev==st.st_dev and entry_stat.st_nlink==1,'object_store_entry')
    if re.fullmatch(r'pack-[a-f0-9]{40}\.(pack|idx)',e.name):names.append(e.name)
    else:need(re.fullmatch(r'pack-[a-f0-9]{40}\.rev',e.name) is not None,'object_store_unexpected')
  need(names and len(names)<=8,'object_store_count')
  for n in names:
   s=os.stat(n,dir_fd=source,follow_symlinks=False);need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=128*1024*1024,'object_source_type_size');copied+=s.st_size
  need(copied<=256*1024*1024,'object_store_bytes');fs=os.statvfs('/tmp');need(fs.f_bavail*fs.f_frsize-copied-8*1024*1024>=(fs.f_blocks*fs.f_frsize+9)//10,'reserve')
  need(sha(pathlib.Path('/usr/bin/git').read_bytes())==GIT_SHA,'git_pin')
  for p in (pathlib.Path('/'),pathlib.Path('/usr'),pathlib.Path('/usr/bin'),pathlib.Path('/usr/bin/git')):
   s=p.lstat();need(s.st_uid==s.st_gid==0 and not s.st_mode&0o022 and not stat.S_ISLNK(s.st_mode),'git_trust')
  with tempfile.TemporaryDirectory(prefix='sysethic-object-reference-') as temp:
   store=pathlib.Path(temp);(store/'objects/pack').mkdir(parents=True);(store/'refs').mkdir();(store/'HEAD').write_text('ref: refs/heads/unborn\n');(store/'config').write_text('[core]\nrepositoryformatversion = 0\nbare = true\n')
   for name in sorted(names):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=source)
    try:
     before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1,'object_source_type');h=hashlib.sha256();n=0
     with (store/'objects/pack'/name).open('xb') as out:
      while n<before.st_size:
       need(time.monotonic()<deadline,'copy_duration');part=os.read(fd,min(65536,before.st_size-n));need(part,'copy_truncated');n+=len(part);h.update(part);out.write(part)
     need(sig(os.fstat(fd))==sig(before)==sig(os.stat(name,dir_fd=source,follow_symlinks=False)),'object_source_mutation');files[name]={'bytes':n,'sha256':h.hexdigest()}
    finally:os.close(fd)
   def constrain():
    resource.setrlimit(resource.RLIMIT_CPU,(60,60));resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,256*1024*1024));resource.setrlimit(resource.RLIMIT_NOFILE,(64,64));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
   env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_SYSTEM':'/dev/null','GIT_OPTIONAL_LOCKS':'0','GIT_TERMINAL_PROMPT':'0','GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1'}
   process=subprocess.Popen(['/usr/bin/git','--no-replace-objects','--git-dir='+str(store),'-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false','cat-file','--batch'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,cwd=temp,bufsize=0,preexec_fn=constrain,start_new_session=True)
   payload_bytes=0;object_count=0;tree_metadata=0
   def read_exact(n):
    out=bytearray()
    while len(out)<n:
     remain=deadline-time.monotonic();need(remain>0,'object_duration');ready,_,_=select.select([process.stdout],[],[],remain);need(ready,'object_duration');part=os.read(process.stdout.fileno(),min(65536,n-len(out)));need(part,'object_truncated');out.extend(part)
    return bytes(out)
   def object_data(oid,kind,limit):
    nonlocal payload_bytes,object_count
    need(re.fullmatch('[a-f0-9]{40}',oid) is not None,'oid');object_count+=1;need(object_count<=20000,'object_count');need(process.stdin.write((oid+'\n').encode())==41,'object_request')
    header=bytearray()
    while not header.endswith(b'\n'):need(len(header)<128,'object_header');header.extend(read_exact(1))
    fields=header.decode('ascii').strip().split();need(len(fields)==3 and fields[:2]==[oid,kind] and fields[2].isdigit(),'object_header');size=int(fields[2]);need(size<=limit,'object_size');payload_bytes+=size;need(payload_bytes<=512*1024*1024,'object_payload_budget')
    raw=read_exact(size);need(read_exact(1)==b'\n','object_delimiter');need(hashlib.sha1(kind.encode()+b' '+str(size).encode()+b'\0'+raw).hexdigest()==oid,'object_hash');return raw
   commit=object_data(COMMIT,'commit',65536);need(sha(commit)==COMMIT_SHA and commit.split(b'\n',1)[0]==b'tree '+TREE.encode(),'approved_commit')
   leaves=[];directories=0
   def tree(oid,prefix='',depth=0):
    nonlocal directories,tree_metadata
    directories+=1;need(directories<=2048 and depth<=32,'tree_directory_budget');raw=object_data(oid,'tree',8*1024*1024);tree_metadata+=len(raw);need(tree_metadata<=128*1024*1024,'tree_metadata_budget');offset=0
    while offset<len(raw):
     end=raw.find(b'\0',offset);need(end>offset and end+21<=len(raw),'tree_shape');mode,name=raw[offset:end].split(b' ',1);need(name not in (b'',b'.',b'..',b'.git') and b'/' not in name,'tree_path');child=raw[end+1:end+21].hex();offset=end+21;n=name.decode('utf-8');path=prefix+n;need(len(path.encode())<=4096,'tree_path')
     if mode==b'40000':tree(child,path+'/',depth+1)
     else:
      need(mode in (b'100644',b'100755',b'120000') and len(leaves)<16384,'tree_leaf');leaves.append({'path':path,'mode':mode.decode(),'git_oid':child})
   tree(TREE);leaves.sort(key=lambda r:r['path'].encode());need(leaves==reference_rows,'reference_tree_different');records=[]
   for r in leaves:
    raw=object_data(r['git_oid'],'blob',4096 if r['mode']=='120000' else 32*1024*1024);row=dict(r,sha256=sha(raw),size_bytes=len(raw))
    if r['mode']=='120000':row['target_utf8']=raw.decode('utf-8')
    records.append(row)
   process.stdin.close();need(process.wait(timeout=max(.1,deadline-time.monotonic()))==0,'git_exit');process=None
   return {'format':'offline-object-reference-evidence-v1','authorizes_execution':False,'production_attestation_created':False,'commit':COMMIT,'tree_oid':TREE,'commit_object_sha256':sha(commit),'records':records,'counts':{'records':len(records),'directories':directories,'payload_bytes':payload_bytes,'tree_metadata':tree_metadata,'object_requests':object_count},'copied_objects':files,'disposable_store_removed_on_return':True,'git_binary_sha256':GIT_SHA,'source_authority':'APPROVED_COMMIT_LITERAL_AND_REHASHED_OBJECT_CHAIN_NOT_SOURCE_OWNERSHIP'}
 finally:
  if process is not None:
   try:os.killpg(process.pid,signal.SIGKILL)
   except ProcessLookupError:pass
   process.wait(timeout=5)
  os.close(source)
