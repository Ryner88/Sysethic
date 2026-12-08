"""Reviewer-run disposable probes. Does not confer independent acceptance."""
import argparse,hashlib,json,pathlib,sys
from unittest.mock import patch
parser=argparse.ArgumentParser();parser.add_argument("candidate");parser.add_argument("--manifest",required=True);args=parser.parse_args();P=pathlib.Path(args.candidate).resolve()
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(P/"SHA256SUMS")==args.manifest,"candidate manifest mismatch"
for line in (P/"SHA256SUMS").read_text().splitlines():
 digest,name=line.split("  ",1);q=pathlib.Path(name);assert not q.is_absolute() and ".." not in q.parts;assert not (P/q).is_symlink() and sha(P/q)==digest,name
sys.path.insert(0,str(P/"tests"));from test_completion_journal import Durable,j,w
results=[]
for case in ("marker_substitution_rejected","reader_fsync_failure_rejected"):
 fixture=Durable();fixture.setUp()
 try:
  obj=fixture.make();report={"status":"QUALIFIED_AND_BOUND_NOT_TRANSPORT_AUTHORIZED","operation_id":fixture.op,"transport_execution_authorized":False}
  for step in j.STEPS:obj.advance(step,report if step=="COMPLETE" else {})
  final=obj.publish_complete(report);rejected=False
  if case=="marker_substitution_rejected":
   (fixture.root/fixture.op/"complete.json").write_text("{}\n")
   try:j.verify_complete(fixture.root/fixture.op,final)
   except w.Stop:rejected=True
  else:
   with patch.object(j.os,"fsync",side_effect=OSError("reviewer synthetic fsync failure")):
    try:j.verify_complete(fixture.root/fixture.op,final)
    except OSError:rejected=True
  results.append({"case":case,"rejected":rejected})
 finally:fixture.doCleanups()
print(json.dumps({"candidate_manifest":args.manifest,"observations":results,"reviewer_decision":"NOT_ISSUED_BY_PROBE","production_operations":0,"services_started":0,"b2_requests":0},sort_keys=True))
sys.exit(0 if all(r["rejected"] for r in results) else 1)
