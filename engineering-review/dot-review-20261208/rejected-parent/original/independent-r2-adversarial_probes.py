"""Independent synthetic probes; pinned candidate unchanged."""
import email.parser,email.policy,hashlib,importlib.util,json,os,subprocess,sys,tempfile
from pathlib import Path
from unittest.mock import patch
ROOT=Path('/tmp/sysethic-metadata-repair-r2-20261115');sys.path.insert(0,str(ROOT/'components'))
import inventory_reader as reader
import capture_adapter as adapter
assert hashlib.sha256((ROOT/'components/inventory_reader.py').read_bytes()).hexdigest()=='c0f220e34828c479e6fd37b23dbf3a1ac79fb01d119847afcd1c3ccfbc84ff7e'
results=[]
def probe(label,raw):
 physical=raw.decode().splitlines();stats=reader.header_accounting(physical);message=email.parser.HeaderParser(policy=email.policy.compat32).parsestr(raw.decode(),headersonly=True)
 try:value=reader.parse_distribution(raw);accepted=True;reason=None
 except reader.InventoryError as error:value=None;accepted=False;reason=str(error)
 results.append({'probe':label,'accepted':accepted,'reason':reason,'identity':value,'accounting':stats,'email_logical_fields':len(list(message.raw_items())),'email_defects':[type(x).__name__ for x in message.defects],'bytes':len(raw)})
base='Metadata-Version: 2.1\nName: Synthetic-Package\nVersion: 1.0\nSummary: synthetic\u2028\u2028\n'
probe('unicode_separator_logical_header_budget', (base+'Classifier: Programming Language :: Python\n'*600+'\n').encode())
probe('unicode_separator_physical_header_budget',(base+'Classifier: Programming Language :: Python\n'*2100+'\n').encode())
probe('unicode_separator_folded_field_budget',(base+'License: synthetic\n'+(' '+'x'*1000+'\n')*200+'\n').encode())
probe('unicode_separator_continuation_budget',(base+'License: synthetic\n'+' x\n'*1800+'\n').encode())
# No malicious shell or application source is used: only a disposable marker hook.
with tempfile.TemporaryDirectory(prefix='sysethic-review-git-synthetic-') as tmp:
 root=Path(tmp);repo=root/'repo';repo.mkdir();marker=root/'hook-ran';hook=root/'synthetic-hook.sh'
 subprocess.run(['/usr/bin/git','init','-q',str(repo)],check=True)
 (repo/'tracked').write_text('synthetic\n');subprocess.run(['/usr/bin/git','-C',str(repo),'add','.'],check=True);subprocess.run(['/usr/bin/git','-C',str(repo),'-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','synthetic'],check=True)
 hook.write_text('#!/bin/sh\nprintf synthetic > '+str(marker)+'\nprintf "token\\000"\n');hook.chmod(0o700)
 subprocess.run(['/usr/bin/git','-C',str(repo),'config','core.fsmonitor',str(hook)],check=True)
 proxy=adapter.InventoryProbe(subprocess,repo,{'versions':{'python':'3.12.3','packages':[['Synthetic','1.0']]}})
 with patch.dict(os.environ,{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent','PYTHONNOUSERSITE':'1','PYTHONSAFEPATH':'1','PYTHONDONTWRITEBYTECODE':'1','GIT_OPTIONAL_LOCKS':'0'},clear=True):
  proxy.check_output(['git','-C',str(repo),'status','--porcelain','--untracked-files=no'])
 results.append({'probe':'service_writable_git_fsmonitor_hook','hook_executed':marker.exists(),'workflow_environment_reproduced':True,'fixture_only':True,'credential_loaded':False})
with tempfile.TemporaryDirectory(prefix='sysethic-review-late-metadata-') as tmp:
 root=Path(tmp)
 def add(name):
  d=root/(name+'.dist-info');d.mkdir(mode=0o700);p=d/'METADATA';p.write_text('Name: '+name+'\nVersion: 1.0\n\n');p.chmod(0o600)
 add('Alpha');add('Beta');original=reader.read_file;calls=[]
 def inject(*args,**kwargs):
  value=original(*args,**kwargs);calls.append(1)
  if len(calls)==5:add('Late')
  return value
 with patch.object(reader,'read_file',side_effect=inject):value=reader.read_inventory(str(root),uid=os.geteuid(),gid=os.getegid(),python_version='3.12.3')
 fresh=reader.read_inventory(str(root),uid=os.geteuid(),gid=os.getegid(),python_version='3.12.3')
 results.append({'probe':'metadata_root_addition_during_second_pass','returned_records':value['distribution_count'],'actual_records_after':fresh['distribution_count'],'change_detected':False,'fixture_only':True})
print(json.dumps({'candidate_reader_sha256':'c0f220e34828c479e6fd37b23dbf3a1ac79fb01d119847afcd1c3ccfbc84ff7e','results':results,'production_operations':0},sort_keys=True,indent=2))
