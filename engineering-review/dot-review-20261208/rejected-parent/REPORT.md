# Gate readiness — recovered engineering candidate, production HOLD

Durable candidate: /home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/candidate-recovered-r1
Branch: fix/b2-upload-endpoint-validation
Base commit: 68150e552b9aad6db8d5f2b895a55ee9e41d4c6d
This is a separate engineering artifact, not a new Git commit, installation or deployment.

## Recovery and identity

On December 8, the prior /tmp audit and gate-readiness r2-r5 packages were absent. Root staging discovery found the preserved capture-bootstrap r2 baseline, whose complete 166-file export was authenticated against manifest 8d1c875d47e106e03cef2d8a881601b6ed0cb1a030df2f9bd79b7d63b0e2b0ed. Its protected source was not modified. Missing r5 identity 239bd720562804bd368d420bc98142407e388fde0b7f796eec4f44d6fa6faac2 was NOT restored.

Later source was reconstructed from local engineering records using literal file extraction and in-memory virtual filesystem transformations. Historical shell commands, tests, source probes, services and operations were not replayed. Sealer/test execution happened only after reconstruction review, as new engineering work. SOURCE-MANIFEST.json records exact file identities and record provenance; SOURCE.diff compares against the authenticated preserved baseline.

Known source identities match: frozen v3 transport 7663b873500178a995385812151d05b41b330c86912c956dd43946480ad98697, metadata reader 3844ac0dc865dbcd43535ecfdf2ac276bd6dfec9af32b842212730e58cd2c0a2, independent 8191-entry reference fabf9805676c6f8992a5a375a5c84f9ec5c262d9433f7fdcb74fa0d15968a9ea, and source probe 5be1fb2c604b6381d0178ae905231803e27c3c8a1c8bac120d4373e09d5310ce. The probe is inert source here; its external prerequisites and freshness have NOT been requalified.

## Repairs retained and new build finding

Retained the three root-authority assertion fixes, journal fixture identity correction, and private empty actor-owned attempt-parent correction. No production owner or validator was changed. Initial recovery tests found fixture modes recreated too permissively and unfilled tool-pin template values. Those recovery errors were corrected, with unsuccessful logs preserved under evidence/reconstruction-first-run.

A new build reproducibility defect was found: hash literals could enter SAFE_CODES, making the previous generated contract hash influence the next build. The builder now excludes 64-character hash literals from the diagnostic-code whitelist. Hash bindings and failure checks remain enforced; this change only removes hashes from reportable error-code strings. Two new tests verify identical consecutive builds and that hashes are excluded. Generated entry hashes are new, not the lost candidate's identity. Independent source review is required.

## Fresh test evidence

Final sequential run: 906 tests, 905 passes, 1 skip, zero failures/errors, 31 suite executions. Tests include overlapping inherited assertions, not unique independent security claims. The helper skip is actual age-tool availability. Earlier unsuccessful runs remain retained and are not reclassified as passes. Source-state hashes were verified unchanged across the final run.

The complete synthetic deployment shape (8191 records, 338484845 tracked bytes), 36-release-file and exact 28-distribution contract checks are covered. These are fixtures, not current production acceptance. Three inert service profiles passed systemd-analyze verify; no services or transient units were started. Actual systemd delivery, mount accessibility, invocation/manager correlation, memory/FD/deadline runtime margins remain UNVERIFIED.

## Exact next step and remaining gates

A new durable /home/atlas/apps/Sysethic/se-retest.py audit is bound to this final package. It authenticates all files before copying into disposable root-private storage, runs 22 real UID/GID/adoption/completion fixture tests, returns sanitized child failures directly, and writes authenticated root-private evidence under verified sticky /var/tmp. It does not install, stage, provision production storage, start services or access production database records or credentials. Execution is operator-required because interactive sudo is unavailable here. No new root results are claimed.

Independent exact-candidate security acceptance is PENDING. Root-owned staging NOT PERFORMED. New exact-candidate systemd rehearsal requires separate authorization and independent runtime acceptance. Fresh deployment/source open-inode/capacity/namespace checks remain outstanding; December 3 evidence is historical. Production attestation publication needs its own authorization; Gate 1 capture, Gate 2 transport and restore remain separate later approvals. No uploader credential readiness or live B2 capability is claimed.

Original conservative timestamp controls remain: source <=60 seconds, capture authorization <=300 seconds, shared verification <=240 seconds, upload start <=900 seconds, exact-version readback <=3600 seconds from the original backup start, including human approval. Never reset time, reuse the failed operation, replace snapshots automatically or blindly retransmit uncertain uploads.

Residual limits include non-atomic filesystem race detection, service-writable deployment contents, native libsystemd and capability-bound finalizer review, and incomplete real sandbox qualification. Refer to OPERATIONS.md, RESOURCE-AND-TRUST.md and REVIEW-REQUEST.md for exact gate procedures; their prior package context does not confer acceptance on this recovery.

Overall verdict: BLOCKED at operator privileged verification and independent acceptance. Engineering reconstruction and fresh synthetic testing are complete. Production remains HOLD.
