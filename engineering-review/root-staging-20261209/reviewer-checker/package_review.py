import pathlib,hashlib,json,ast,subprocess,os,stat
R=pathlib.Path(__file__).resolve().parent;B=R.parent;C=B/'candidate-journal-age-r3';sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest();checker=R/'authenticate_exact_r3.py';pin=sha(checker)
bootstrap=f'''import os,stat,hashlib
p={str(checker)!r}
f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
try:
 s=os.fstat(f)
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>65536:raise SystemExit('checker_type_or_size')
 with os.fdopen(f,'rb',closefd=False) as stream:raw=stream.read(65537)
 if len(raw)!=s.st_size or hashlib.sha256(raw).hexdigest()!={pin!r}:raise SystemExit('checker_identity')
finally:os.close(f)
exec(compile(raw,p,'exec'),{{'__name__':'__main__','__file__':p}})
'''
(R/'BOOTSTRAP.py').write_text(bootstrap);command='/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/nonexistent LANG=C.UTF-8 /usr/bin/python3.12 -I -S -B - <<\'PY\'\n'+bootstrap+'PY\n';(R/'PROPOSED-READ-ONLY-COMMAND.sh').write_text(command);ast.parse(bootstrap);p=subprocess.run(['/bin/bash','-n',str(R/'PROPOSED-READ-ONLY-COMMAND.sh')],capture_output=True);assert p.returncode==0
for line in (C/'SHA256SUMS').read_text().splitlines():
 h,n=line.split(maxsplit=1);assert sha(C/n)==h
assert sha(C/'SHA256SUMS')=='8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58'
assert sha(pathlib.Path('/home/atlas/apps/Sysethic/se-authenticate-r3-staging.py'))=='8bac8eeb4e1f18b07870559bc368a131aae66dfbbf37499b757a841f6aa07b5a'
tools={}
for name,h in [('/usr/bin/python3.12','6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'),('/usr/bin/env','886e5fa8be716b03eeda48856e0f04493f2969fc148fb7812594ffac647fa050'),('/usr/bin/sudo','6ae6665cc51295ea8aaba94a3377dafa563f950aafc6296c0704fb33401a31ff')]:
 q=pathlib.Path(name);s=q.stat();assert sha(q)==h and s.st_uid==s.st_gid==0 and not s.st_mode&0o022;tools[name]={'sha256':h,'mode':oct(stat.S_IMODE(s.st_mode))}
result={'reviewer':'independent_r3_reviewer, delegated AI technical reviewer, separate from implementer, same VPS environment','decision':'READ_ONLY_EXACT_R3_CHECKER_READY_FOR_OPERATOR_EXECUTION','checker_sha256':pin,'original_checker_sha256':'8bac8eeb4e1f18b07870559bc368a131aae66dfbbf37499b757a841f6aa07b5a','bootstrap_sha256':sha(R/'BOOTSTRAP.py'),'proposed_command_sha256':sha(R/'PROPOSED-READ-ONLY-COMMAND.sh'),'tools':tools,'checker_test_executions':10,'test_failures':0,'test_errors':0,'test_skips':0,'actual_root_authentication_executed':False,'root_staging_independently_authenticated':False,'sudo_noninteractive_available':False,'sudo_probe_exit':1,'sudo_probe_reason':'sudo: a password is required','operator_staging_success':'reported by operator; not independently observed here','candidate_all_indexed_files_unchanged':True,'staging_modified':False,'units_started':0,'network_b2':0,'production_access':0,'runtime_rehearsal_ready':False,'runtime_blockers':['No independently controlled root observation yet; use sealed checker operator-run if root cannot be delegated','Accepted bytes retain old R2 STAGE and fixed production paths/units; require separate derived sealed nonproduction rehearsal artifact and independent review/authorization'],'checker_limits':{'read_bytes':160*1024*1024,'component_bytes':64*1024*1024,'file_bytes':8*1024*1024,'visits':65536,'namespace_entries_per_pass':4096,'depth':16,'checked_seconds':240},'syntax_only_checks':{'bootstrap_ast':'PASS','bash_n_exit':p.returncode,'root_command_executed':False}}
(R/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
report=f'''# Independent read-only staging-authentication preparation

**Decision: own exact-R3 read-only checker is ready for operator execution. Actual root-stage authentication remains unobserved by this reviewer. Runtime rehearsal is not ready or authorized.**

Reviewer: independent_r3_reviewer, delegated AI technical reviewer, separate from implementer, same VPS environment. All actual checker tests ran as atlas UID/GID1000. Operator reports authorized staging success; that is an operator report, not an independently controlled root observation. `/usr/bin/sudo -n /usr/bin/true` failed exit1 with “sudo: a password is required” (two availability probes, final captured in COMMANDS.json). No password was requested, no checker ran as root, and no staged bytes or units were executed. No staging, candidate or production modification occurred.

## Existing checker assessment and replacement

Reviewed se-authenticate-r3-staging.py SHA2568bac8eeb4e1f18b07870559bc368a131aae66dfbbf37499b757a841f6aa07b5a, copied as original-checker-reviewed.py. It is read-only by code inspection and can report hashes/modes for its fixed paths when delivered through an authenticated clean-environment memory bootstrap. However, it lacks a checked deadline/cumulative traversal budget and mount/held-lineage validation; its process exits0 even on HOLD; and its top-level success accepts either old or new staging path. Therefore I do not recommend using its aggregate boolean as exact-new-R3 authentication. These are procedure limitations, not evidence of staged corruption.

Prepared authenticate_exact_r3.py SHA256`{pin}`. It opens only `/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r3-20261209`, no arbitrary CLI/root/environment override. It requires root identity and isolated system interpreter. It validates accepted manifest8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58, all415 component hashes/416-file namespace, root:root0700 directories, root:root0600 single-link regular files, no-follow descriptors, mount/lineage identities and a second complete hash/namespace read pass. No fsync, writes, chmod, repairs, unit or subprocess operations occur in the checker. HOLD returns exit1. It does not read old R2 staging or production data.

The bounded read-only traversal helpers derive from the separately reviewed staging helper38ee6ea3325b6f2fb08d054f56cbed8de462624abcbb59273270d2b107a6eaa4; only pure read/check helpers were copied, not its stage/write functions. Bounds:160MiB cumulative regular/proc reads,64MiB component bytes,8MiB/file,16 path levels,65536 cumulative visits,4096 entries per namespace pass, checked240s. Synchronous I/O can still stall; metadata/hash rechecks detect observed races and do not prove an atomic snapshot or defeat arbitrary privileged ABA mutation.

Independent tests:10 passes, zero failures/errors/skips. Disposable fixtures mapped ROOT_UID/GID only within tests and used415 synthetic files. Cases include two-pass success with write/fsync/mkdir prohibited, changed content, symlink, unexpected entry, wrong mode, expired deadline, mutation between passes and read-error FD cleanup. Two policy tests retained actual root policy (atlas rejected before inspection; /tmp writable trust chain rejected). Direct atlas checker execution returned expected root-required HOLD/exit1; this is not a root-stage observation. Raw commands/stdout/stderr preserved.

## Exact proposed operator procedure

Use the literal command in PROPOSED-READ-ONLY-COMMAND.sh, SHA256`{result['proposed_command_sha256']}`. BOOTSTRAP.py SHA256`{result['bootstrap_sha256']}`. It clears environment before trusted Python startup, opens bounded no-follow regular checker bytes, checks the pin above and compiles/executes the same buffer from memory. AST syntax and `/bin/bash -n` passed; the proposed root command was not executed. Do not run an unauthenticated workspace shell-script pathname or a separately hashed checker pathname directly. Operator action is needed because noninteractive root access is unavailable; never send a password to this reviewer.

Accept only exit0 and JSON status EXACT_R3_ENGINEERING_STORAGE_AUTHENTICATED for the exact new path, candidate manifest8f697..., component_files415, total_files416, root_staging_authenticatedtrue and counters within bounds. Any HOLD/exit1 is a stop, not permission to retry, repair or provision. Retain full command output/exit and delivery pins. Root output from this procedure is **operator-run reviewer-authored authentication**, not reviewer-controlled root execution. Independent reviewer should reconcile the returned result and its provenance; do not relabel operator-run execution as independently observed privileged execution. Checker output explicitly retains reviewer_controlled_root_executionfalse. The staging operation's durability assertion is historical: this read-only checker authenticates present bytes/metadata and does not fsync or reproduce publication durability.

Pinned launch tools independently remeasured: Python3.12 SHA256{tools['/usr/bin/python3.12']['sha256']}; env SHA256{tools['/usr/bin/env']['sha256']}; sudo SHA256{tools['/usr/bin/sudo']['sha256']}; all root-owned, non-group/world writable. No sudo, shell bootstrap or privileged checker operation was executed beyond the denied availability probe.

## Engineering copy does not establish runtime compatibility

Accepted operator_entry.py:6 and components/startup_launcher.py:14 still bind STAGE to old `/usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r2-20261203`. operator_entry.py:61 also requires its own __file__ at that exact entry; components/isolated_verify.py:37 and finalizer_launcher.py launch entries through startup_launcher.STAGE. New R3 directory is storage only. Invoking it as native production/rehearsal entry would not make those bindings compatible. Do not populate/alias the old path or change the sealed candidate to work around this.

OPERATIONS.md explicitly requires a separately sealed nonproduction rehearsal package, unique units, synthetic paths/authorizations and reviewed substitutions/derived hashes. The following derivation inventory is required before execution; these are proposed names, not provisioned resources or complete implementation:

| Binding | Current source | Nonproduction derivation required |
| --- | --- | --- |
| Stage/entry identity | operator_entry.STAGE; startup_launcher.STAGE; entry __file__ check | New independently sealed rehearsal artifact root; exact entries and startup/finalizer/verify references consistently rebound |
| Source tree/database | workflow_common.PRODUCTION; capture_session.DEPLOYMENT/DATABASE; deployment_identity.APPROVED_LOCATION; contract/reference policies | Synthetic tree and SQLite under proposed `/var/lib/sysethic-r3-rehearsal-20261209/source`; new fixture inode/device/commit/reference bindings, never production `/opt/saaoe` |
| Units/caller identity | workflow_common.CAPTURE_UNIT/VERIFY_UNIT; capture_session.UNIT; startup_bridge.BROKER; completion_profile.UNIT; isolated_verify.UNIT; attestation caller allowlists | Unique `sysethic-r3-review-20261209-{{source,capture,broker,verify,finalize}}.service`; update all caller/cgroup/manager checks and journal expectations consistently |
| Private state | workflow_common ATTEMPTS/SNAPSHOTS/RUNTIME_ROOT/DRAFT_ROOT/SPEC_ROOT/INBOX_ROOT/DISPATCH_ROOT/AUTH_ROOT; attestation_integration.STORAGE; operator_entry.STORAGE; privileged_dispatcher.OFFHOST_ROOT | Separate synthetic attempts/backups/runtime/specifications/dispatch/authorizations/attestations/offhost under rehearsal root, preserving original ownership/denials and no transport authority |
| Socket/verify/credentials | startup_bridge.SOCKET_ROOT; isolated_verify.VIEW; `/run/credentials/<unit>/...`; recipient LoadCredential/source | Unique `/run/sysethic-r3-review-20261209-...` socket and verify views; credential paths derived from unique units, synthetic public recipient, no production credential paths |
| Sandbox properties | capture_profile.ROOT and exact ReadWritePaths/InaccessiblePaths/NoExecPaths; completion_profile.WRITE_PATHS/NO_EXEC; isolated_verify properties; broker policies | Exact synthetic path allowlists/binds, retain production paths inaccessible, capability/UID/GID and absolute budgets unchanged; revalidate actual manager-returned properties |
| Hash delivery/acceptance | build_credentials.py; worker_entry.py/broker_entry.py/verify_entry.py; startup-contract.json; startup_launcher.CONTRACT_SHA; finalizer/verify entry SHA pins; independent review/runtime receipt literals | Regenerate complete derived entries/contracts/pins and manifests in new package, retain before/after derivation inventory and new exact-candidate review; do not fabricate production acceptance records |

This inventory includes identified primary bindings, not a license for global text replacement or proof that every transitive literal is covered. A full literal/AST dependency inventory and independently authenticated derivation diff must accompany the future concrete package. Static profiles still execute /usr/bin/false; syntax passing is not a runnable fixture. No actual manager-owner provenance, RefUnit lifetime, sandbox, service UID/GID transitions, descriptor delivery, resource/cancellation/cleanup or runtime compatibility was established here. The original implementation acceptance remains limited to its original exact hash and technical scope; any derived package needs its own review and authorization. Root-stage present-state authentication and a separately reviewed concrete rehearsal package remain blocking gates for runtime authorization.

## Preservation and evidence

Source checker8bac... and all accepted candidate415 indexed bytes/manifest reauthenticated unchanged. No root writes or staging mutations. COMMANDS.json records10-test invocation, expected atlas rejection and denied sudo probe. package_review.py records pin/procedure generation and preservation checks; RESULT.json is machine-readable. Original checker and reviewer-created checker/test/bootstrap/procedure are retained; SHA256SUMS covers every packet file except itself. No mutable scratch exclusions.
'''
(R/'REPORT.md').write_text(report)
lines=[]
for q in sorted(R.rglob('*')):
 if q.is_file() and q!=R/'SHA256SUMS':lines.append(sha(q)+'  '+str(q.relative_to(R))+'\n')
(R/'SHA256SUMS').write_text(''.join(lines));print(json.dumps({'checker':pin,'bootstrap':result['bootstrap_sha256'],'command':result['proposed_command_sha256'],'manifest':sha(R/'SHA256SUMS'),'report':sha(R/'REPORT.md'),'result':sha(R/'RESULT.json'),'files':len(lines)},indent=2))
