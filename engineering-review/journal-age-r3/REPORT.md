# Journal and installed-age repair r3 — production HOLD

Parent: candidate-attempt-guard-r2, manifest 970e65658c9c1b1314b5e76fcef084d880825667763be9542a0d2b3fbd1cefc4. The sealed parent, Dot archive and public review branch remain unchanged. This is a separate engineering candidate, not installed or root-staged. No independent approval is asserted.

## Repairs

Completion verification now opens the parent and operation directories through no-follow descriptors, validates private ownership and modes, requires the directory operation identifier to equal the report, opens exactly eight bounded regular records, rejects hardlinks/symlinks/special files, and bounds each read to 1 MiB. The actual complete.json is parsed with duplicate-key rejection and compared to the supplied report. The status and transport-authority fields and complete hash chain must agree. Every record is fsynced, then the operation directory and its parent are fsynced. Namespace, file identities and parent path identity are reconciled before acceptance. Any read, identity or sync error raises, never returns successful verification.

The writer already fsyncs record data, no-replace renames and containing directories; directory creation fsyncs its parent. These controls remain. A reader can establish durability of a visible valid marker through its own successful synchronization; it does not infer that the original writer acknowledged success. Interrupted or failed writer state, explicit HOLD records, pending files and extra namespace entries reject. No retry, upload, capture or journal-repair API is introduced.

The obsolete age skip is replaced by an explicit /usr/bin/age test with root-owned regular-file/non-writable checks and SHA-256 529450dfeaf3055cb24d76789d0b1f5eb8cd23e03dc4add64f84776df1272b02. Missing or changed tooling fails rather than skips. Only synthetic public-recipient encryption is tested; no private identity or production restore is exercised. The prior candidate's skip remains part of immutable history.

## Evidence and scope

Fresh evidence is under evidence/. All previous test logs are under inherited-r2-evidence/ and cannot be counted as current execution. The fresh full run completed 953 executions in 33 suites: 953 passes, zero failures/errors, zero skips. The journal suite includes 31 tests, and all 65 helper tests passed. These include overlapping inherited assertions and are not 953 unique independent security cases. Inert static profiles passed systemd-analyze verify. No units were started. Source bindings are regenerated; original approved transport and helper implementation sources remain unchanged.

## Remaining acceptance requirements

Independent reproduction and review must be performed and documented by Dot. The author cannot self-certify independence. New root fixtures must be rerun with operator authorization; 28 root passes from r2 are inherited evidence only. Actual systemd delivery for this candidate, fresh production preflight, production attestation and Gate 1/Gate 2 remain separate gates.

## Durability and race limitations

Process-exit injection tests observable ordering, not hardware power-loss persistence. fsync success relies on kernel/filesystem/storage guarantees. An unrecorded writer error cannot be reconstructed from bytes alone. The completion reader does not reinterpret a failed operation as transport authority. I/O errors require investigation, never blind retry. Root-controlled directories prevent service-user replacement, but concurrent privileged mutation cannot be made atomic by before/after checks. Final checks have a residual race window. Verification is bounded to eight records and at most 8 MiB of content; synchronous filesystem I/O can stall and still relies on enclosing operation/unit duration enforcement. No atomic filesystem snapshot is claimed.
