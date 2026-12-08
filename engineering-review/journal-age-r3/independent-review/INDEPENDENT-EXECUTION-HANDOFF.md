# Independent execution still required

Dot's supplied report is BLOCKED. This task makes no candidate change and grants no runtime authority.

The VPS currently has the pinned executables:

- /usr/bin/python3.12: SHA-256 6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410, version 3.12.3.
- /usr/bin/age: SHA-256 529450dfeaf3055cb24d76789d0b1f5eb8cd23e03dc4add64f84776df1272b02, version 1.1.1.

These identities were remeasured by the implementer after receipt of Dot's report. That observation is not independent reproduction. Dot's Python 3.12.16 must not silently substitute for the pinned executable.

Arrange a reviewer-controlled VPS review session or another independently approved environment containing the exact pinned tooling. If using an operator, Dot must first define and explicitly accept the independence protocol; implementer-controlled runs cannot automatically qualify. Do not share passwords, tokens or private keys in the handoff.

Before execution, the independent reviewer must authenticate the candidate and archives, specify their own commands/probes and expected outcomes, and direct execution in disposable synthetic fixtures. Cover marker substitution and fsync-failure reproductions against parent and repair, the inherited root-private attempt boundary, the actual pinned age assertion, authorization bindings and relevant regressions. The provided author tests and reviewer_reproduce.py may inform the plan but are not proof of independent execution.

Record exact command bytes, hashes of any reviewer probes, executable versions and digests, operation scope, actual stdout/stderr/exit codes, failed assertions and skips. Preserve failures. Any privileged fixture execution needs applicable operator authorization; no systemd or production action is authorized by the reproduction phase. Reviewer evidence must distinguish its execution from historical author/operator logs. Do not fabricate reviewer identity, execution, or approval.

Dot must then issue a new explicit decision bound to exact candidate 8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58, or retain BLOCKED. Only after independent acceptance should root-controlled staging be authenticated and a separate nonproduction rehearsal authorization considered. The directory-enumeration and synchronous-I/O residuals must be addressed in that runtime acceptance plan. Never weaken finalizer-success/invocation requirements or infer operational authority from a visible marker.

No candidate tests were rerun, no systemd units started, and no production files or credentials accessed by this documentation step. Gate 1 and Gate 2 remain HOLD.
