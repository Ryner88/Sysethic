"""Full-size synthetic bytes, real approved path/size shape, extra namespace.
Does not read the deployed application, invoke Git, or establish production trust.
"""
import sys,pathlib,os,json,hashlib,tempfile,unittest,resource
from dataclasses import replace
P=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(P/'components'))
import attestation_core as c
import capture_session as cs
from operation_budget import OperationBudget
class Scale(unittest.TestCase):
 def test_two_full_size_phases_with_complete_namespace_budget(self):
  raw=(P/'test-fixtures/offline-object-reference.json').read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),'fabf9805676c6f8992a5a375a5c84f9ec5c262d9433f7fdcb74fa0d15968a9ea');reference=json.loads(raw);rows=[];chunk=b'\0'*65536
  with tempfile.TemporaryDirectory(prefix='sysethic-complete-scale-') as directory:
   root=pathlib.Path(directory)/'app';root.mkdir()
   for old in reference['records']:
    path=root/old['path'];path.parent.mkdir(parents=True,exist_ok=True);mode=old['mode']
    if mode=='120000':
     target=cs.TRACKED_LINKS[old['path']];os.symlink(target,path);data=target.encode();sha=hashlib.sha256(data).hexdigest();oid=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest();size=len(data)
    else:
     size=old['size_bytes'];h=hashlib.sha256();g=hashlib.sha1(b'blob '+str(size).encode()+b'\0');remaining=size
     with path.open('wb') as stream:
      while remaining:part=chunk[:min(remaining,len(chunk))];stream.write(part);h.update(part);g.update(part);remaining-=len(part)
     path.chmod(0o755 if mode=='100755' else 0o644);sha=h.hexdigest();oid=g.hexdigest()
    row={'path':old['path'],'kind':'symlink' if mode=='120000' else 'file','git_mode':mode,'git_blob_oid':oid,'sha256':sha,'size_bytes':size}
    if mode=='120000':row.update(target_utf8=target,target_policy='approved-external-data-leaf' if target.startswith('/') else 'approved-internal-data-leaf')
    rows.append(row)
   extra=root/'venv';extra.mkdir();folders=[]
   for i in range(1203):p=extra/('d'+str(i).zfill(4));p.mkdir();folders.append(p)
   for i in range(9202):(folders[i%len(folders)]/('f'+str(i).zfill(5))).write_bytes(b'synthetic untracked data')
   worker=cs.worker_budget('a'*32);worker.charge('metadata',22*1024*1024+8025024);results=[]
   for phase in ('preflight','postcapture'):
    with worker.session(phase):results.append(c.Verifier(str(root),rows,link_policy=cs.TRACKED_LINKS,budget=worker).verify())
   self.assertEqual([r['records'] for r in results],[8191,8191]);self.assertLessEqual(worker.used['metadata'],worker.limits.metadata);self.assertEqual(worker.used['fds'],0);self.assertGreater(max(r['size_bytes'] for r in rows),16*1024*1024)
   report={'scope':'SYNTHETIC_BYTES_APPROVED_PATH_AND_SIZE_SHAPE_NOT_PRODUCTION','tracked_entries':8191,'tracked_bytes':sum(r['size_bytes'] for r in rows),'extra_directories':1204,'extra_regular_files':9202,'used':dict(worker.used),'metadata_limit':worker.limits.metadata,'metadata_limit_previous_worker':256*1024*1024,'old_limit_would_be_exceeded':worker.used['metadata']>256*1024*1024,'peak_fds':worker.peak_fds,'process_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'atomic_consistency':False};self.assertTrue(report['old_limit_would_be_exceeded']);(P/'evidence/full-size-scale-result.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':unittest.main(verbosity=2)
