"""Deterministic isolated build; never installs or invokes a workflow."""
from pathlib import Path
import hashlib,json,re,ast
P=Path(__file__).resolve().parent
sha=lambda raw:hashlib.sha256(raw).hexdigest()
canonical=lambda value:(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
finalizer=P/'components/finalizer_launcher.py'
finalizer.write_text(re.sub(r"FINALIZER_ENTRY_SHA='[^']+'","FINALIZER_ENTRY_SHA='"+sha((P/'operator_entry.py').read_bytes())+"'",finalizer.read_text()))
verifier=P/'components/isolated_verify.py'
verifier.write_text(re.sub(r"VERIFY_ENTRY_SHA='[^']+'","VERIFY_ENTRY_SHA='"+sha((P/'verify_entry.py').read_bytes())+"'",verifier.read_text()))
files=sorted((P/'components').glob('*.py'))+sorted((P/'components').glob('*.json'))
worker={f.name:sha(f.read_bytes()) for f in files if f.name not in {'startup_launcher.py','startup_runtime.py','broker_host.py','capture_evidence.py','captured_qualification.py','gate1_completion.py','completion_journal.py','completion_observer.py','completion_profile.py','finalizer_launcher.py','gate_preflight.py','unit_lifetime.py','isolated_verify.py','root_attempts.py'}}
codes=set()
for f in files:
 for node in ast.walk(ast.parse(f.read_text()) if f.suffix=='.py' else ast.parse('')):
  if isinstance(node,ast.Constant) and isinstance(node.value,str) and re.fullmatch('[a-z][a-z0-9_:-]{2,100}',node.value) and not re.fullmatch('[a-f0-9]{64}',node.value):codes.add(node.value)
template=(P/'worker_entry.in').read_text()
def render(template,pins):return template.replace('__CODE_PINS__',repr(dict(sorted(pins.items())))).replace('__SAFE_CODES__',repr(tuple(sorted(codes))))
entry=render(template,worker).encode();(P/'worker_entry.py').write_bytes(entry)
contract=canonical({'format':'sysethic-startup-code-v1','code_pins':worker,'entry_sha256':sha(entry)})
(P/'startup-contract.json').write_bytes(contract)
launcher=P/'components/startup_launcher.py';launcher.write_text(re.sub(r"CONTRACT_SHA='[a-f0-9]{64}'","CONTRACT_SHA='"+sha(contract)+"'",launcher.read_text()))
# Broker has a separate credential set. Worker never receives publisher code.
broker={f.name:sha(f.read_bytes()) for f in files}
bt=template.replace("UNIT='saaoe-qualification-capture.service'","UNIT='saaoe-qualification-broker.service'").replace("==['worker']","==['broker']").replace("==(996,987)","==(0,0)").replace("os.getgroups() in ([],[987])","set(os.getgroups()) <= {0,987}").replace('{0,996}','{0}').replace('module.authenticate(CODE_PINS);module.install(sources)','module.authenticate(CODE_PINS,unit=UNIT);module.install(sources,unit=UNIT)')
start=bt.index(' request=c.parse(launch);')
end=bt.index('\nSTARTED=',start)
bt=bt[:start]+''' request=c.parse(launch);require(type(request) is dict and set(request)=={'format','operation_id','schema_sha256','publish_authorization_sha256','attestation_sha256'} and request['format']=='sysethic-gate1-broker-v1','entry_launch_schema')
 require(request['schema_sha256']==hashlib.sha256(sources['attestation.schema.json']).hexdigest(),'entry_schema_hash');schema=c.parse(sources['attestation.schema.json'])
 import capture_profile,capture_session,broker_host
 budget=capture_session.root_budget(request['operation_id']);capture_profile.verify_runtime_image(budget)
 require(time.monotonic()-STARTED<=10,'entry_startup_duration');accounting['metadata']+=used;require(accounting['metadata']<=20*1024*1024,'entry_startup_budget')
 budget.charge('metadata',accounting['metadata']);budget.charge('directories',accounting['directories'])
 return broker_host.run(request,schema,budget)
'''+bt[end:]
bt=bt.replace('CAPTURE_WORKER_COMPLETED_NOT_GATE1_ACCEPTED','BROKER_COMPLETED_NOT_GATE1_ACCEPTED')
(P/'broker_entry.py').write_text(render(bt,broker))
print(json.dumps({'worker_components':len(worker),'broker_components':len(broker),'worker_entry_sha256':sha(entry),'contract_sha256':sha(contract)}))
