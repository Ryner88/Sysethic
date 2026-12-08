"""Authenticate root fixture logs; export only as atlas, with no root writes.
Never starts services, runs tests, reads credentials or accesses production DB.
"""
import os,stat,ast,json,pathlib,hashlib
CHECK=pathlib.Path('/home/atlas/apps/Sysethic/se-journal-r3-evidence.py')
CHECK_PIN='173482ffb8f7d18b1eed21bba9ac98d78ace1f3b5c08542a6f6e87298275679f'
DEST=pathlib.Path('/home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/journal-age-r3-root-handoff')
D=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
sha=lambda b:hashlib.sha256(b).hexdigest()
def need(v,code):
 if not v:raise RuntimeError(code)
def main():
 need(os.geteuid()==os.getegid()==0,'root_read_only_access_required');fd=os.open(CHECK,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=65536,'verifier_file');raw=os.read(fd,65537);need(sha(raw)==CHECK_PIN,'verifier_identity')
 finally:os.close(fd)
 nodes=[]
 for n in ast.parse(raw).body:
  if isinstance(n,(ast.Import,ast.ImportFrom,ast.FunctionDef)):nodes.append(n)
  elif isinstance(n,ast.Assign) and all(isinstance(t,ast.Name) and t.id in {'E','EPIN','CPIN','STAGE','D','F','sha'} for t in n.targets):nodes.append(n)
 ns={};exec(compile(ast.Module(body=nodes,type_ignores=[]),str(CHECK),'exec'),ns);verification=ns['verify']();root=ns['directory'](ns['E'])
 try:
  manifest=ns['read'](root,'SHA256SUMS',65536);files={'SHA256SUMS':manifest}
  for line in manifest.decode().splitlines():
   pin,name=line.split('  ',1);data=ns['read'](root,name,1024*1024);need(sha(data)==pin,'source_changed');files[name]=data
 finally:os.close(root)
 parent=os.open('/',D)
 try:
  for name in DEST.parts[1:]:child=os.open(name,D,dir_fd=parent);os.close(parent);parent=child
  s=os.fstat(parent);need((s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(1000,1000,0o700),'private_dot_directory')
  pid=os.fork()
  if pid==0:
   try:
    os.setgroups([]);os.setgid(1000);os.setuid(1000);need((os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(1000,1000,1000,1000) and not os.getgroups(),'export_identity');cap=[x for x in pathlib.Path('/proc/self/status').read_text().splitlines() if x.startswith('CapEff:')];need(len(cap)==1 and int(cap[0].split()[1],16)==0,'export_capabilities');os.umask(0o077);os.mkdir('root-evidence',0o700,dir_fd=parent);target=os.open('root-evidence',D,dir_fd=parent)
    try:
     for name,data in files.items():
      need('/' not in name and name not in ('.','..'),'export_filename');f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=target)
      with os.fdopen(f,'wb') as out:out.write(data);out.flush();os.fsync(out.fileno())
     os.fsync(target);os.fsync(parent)
    finally:os.close(target)
    os._exit(0)
   except BaseException:os._exit(1)
  _,status=os.waitpid(pid,0);need(status==0,'exclusive_unprivileged_export_failed')
 finally:os.close(parent)
 verification=ns['verify']()
 return {'status':'R3_ROOT_LOGS_AUTHENTICATED_AND_EXPORTED','destination':str(DEST/'root-evidence'),'source_manifest':ns['EPIN'],'candidate_manifest':ns['CPIN'],'files':len(files),'writer_uid':1000,'writer_gid':1000,'root_source_unchanged':True,'runtime_staging':verification['runtime_staging'],'tests_rerun':0,'services_started':0,'production_writes':0,'b2_requests':0,'independent_acceptance':False}
try:result=main()
except BaseException as error:result={'status':'HOLD_DOT_LOG_EXPORT_INCOMPLETE','error_type':type(error).__name__,'reason':str(error) if isinstance(error,RuntimeError) else 'protected_evidence_or_private_copy_failed','tests_rerun':0,'services_started':0,'production_writes':0,'b2_requests':0}
print(json.dumps(result,sort_keys=True))
