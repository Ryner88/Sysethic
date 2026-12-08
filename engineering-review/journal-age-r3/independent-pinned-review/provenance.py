import pathlib,hashlib,json,difflib,subprocess
R=pathlib.Path(__file__).resolve().parent;B=R.parent;C=B/'candidate-journal-age-r3';P=B/'candidate-attempt-guard-r2';sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
s=json.loads((C/'SOURCE-MANIFEST.json').read_text());seen=set()
for row in s['files']:
 p=C/row['path'];assert row['path'] not in seen;seen.add(row['path']);assert sha(p)==row['sha256'] and p.stat().st_size==row['bytes']
changes=json.loads((C/'CHANGED-FILES-R3.json').read_text())
for row in changes:
 assert sha(C/row['path'])==row['after_sha256'];assert (sha(P/row['path']) if (P/row['path']).exists() else None)==row['before_sha256']
allpaths=set(str(p.relative_to(C)) for p in C.rglob('*') if p.is_file())|set(str(p.relative_to(P)) for p in P.rglob('*') if p.is_file())
deltas=[]
with (R/'independent-full.diff').open('w') as f:
 for name in sorted(allpaths):
  p=P/name;c=C/name;a=p.read_bytes() if p.exists() else b'';b=c.read_bytes() if c.exists() else b''
  if a!=b:
   deltas.append(name);f.writelines(difflib.unified_diff(a.decode(errors='replace').splitlines(True),b.decode(errors='replace').splitlines(True),fromfile='r2/'+name,tofile='r3/'+name))
source_changes=[]
with (R/'source-delta.diff').open('w') as f:
 for row in changes:
  name=row['path']
  if name.endswith('.py') and name not in ['broker_entry.py','worker_entry.py','verify_entry.py']:
   source_changes.append(name);a=(P/name).read_text() if (P/name).exists() else '';f.writelines(difflib.unified_diff(a.splitlines(True),(C/name).read_text().splitlines(True),fromfile='r2/'+name,tofile='r3/'+name))
root=B/'journal-age-r3-root-handoff/root-evidence'
for p in root.rglob('SHA256SUMS'):
 for line in p.read_text().splitlines():
  h,n=line.split(maxsplit=1);assert sha(p.parent/n.lstrip('*'))==h
out={'source_manifest_sha256':sha(C/'SOURCE-MANIFEST.json'),'source_entries_authenticated':len(seen),'declared_changes_authenticated':len(changes),'independent_full_diff_sha256':sha(R/'independent-full.diff'),'different_paths':deltas,'source_delta_paths':source_changes,'nested_export_checksums_authenticated':True}
(R/'provenance.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2))
