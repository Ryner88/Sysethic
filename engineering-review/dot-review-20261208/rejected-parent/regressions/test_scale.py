"""Production-shaped paths with SYNTHETIC bytes; not deployment verification."""
import json,os,pathlib,sys,unittest
sys.path[:0]=[str(pathlib.Path(__file__).parent),str(pathlib.Path(__file__).parents[1]/'components')]
from test_attestation import Tree,row,a,P
from operation_budget import OperationBudget
class Scale(Tree):
 def verify(self,rows=None,**kw):
  budget=OperationBudget('1'*32)
  with budget.session('preflight'):return a.Verifier(str(self.root),rows or self.rows,link_policy={r['path']:r['target_utf8'] for r in rows or self.rows if r['kind']=='symlink'},budget=budget,**kw).verify()
 def test_8191_paths(self):
  (self.root/'a').unlink()
  path=P/'test-fixtures/offline-object-reference.json'
  self.assertEqual(__import__('hashlib').sha256(path.read_bytes()).hexdigest(),'fabf9805676c6f8992a5a375a5c84f9ec5c262d9433f7fdcb74fa0d15968a9ea')
  data=json.loads(path.read_bytes());rows=[];targets={'src/venv/bin/python':'python3','src/venv/bin/python3':'/usr/bin/python3','src/venv/bin/python3.12':'python3','src/venv/lib64':'lib'}
  for record in data['records']:
   n=record['path'];q=self.root/n;q.parent.mkdir(parents=True,exist_ok=True);mode=record['mode']
   if mode=='120000':raw=targets[n].encode();os.symlink(targets[n],q)
   else:raw=b'synthetic:'+n.encode();q.write_bytes(raw);q.chmod(0o755 if mode=='100755' else 0o644)
   rows.append(row(n,raw,mode))
  result=self.verify(rows);self.assertEqual(result['records'],8191)
  (P/'evidence/scale-result.json').write_text(json.dumps({'scope':'SYNTHETIC_CONTENT_REAL_PATH_SHAPE_NOT_PRODUCTION_VERIFICATION',**result},indent=2)+'\n')
 def test_16385_records_rejected(self):
  with self.assertRaises(a.Reject):self.verify([row(str(i)) for i in range(16385)])
 def test_git_symlink_rejected(self):
  os.symlink('/tmp',self.root/'.git')
  with self.assertRaises(a.Reject):self.verify()
if __name__=='__main__':
 # Avoid inherited Tree repetitions in this independent scale run.
 suite=unittest.TestSuite(Scale(n) for n in ('test_8191_paths','test_16385_records_rejected','test_git_symlink_rejected'));r=unittest.TextTestRunner(verbosity=2).run(suite);raise SystemExit(not r.wasSuccessful())
