# Attempt-path integration repair — production HOLD

Candidate: /home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/candidate-attempt-guard-r2
Parent manifest: de174cd4181d052b9e71c224382dae043454d1ce8d5d2860a97a20df4362ceaf
Branch: fix/b2-upload-endpoint-validation
Base commit: 68150e552b9aad6db8d5f2b895a55ee9e41d4c6d
Separate engineering artifact; no new Git commit, root staging or production installation.

## Exact repair

Finding F-01 was caused by service-account specification code traversing root-owned 0700 authoritative attempt storage. The repair leaves that ownership and mode intact. New root_attempts.Guard performs descriptor-relative negative observations for only the authenticated operation, under the original budget and current authorization/source context. A captured-session-only RPC permits two fixed ordered phases. Receipts bind operation, path, phase, authorization digest and capture-evidence digest, with transport authority false.

The generator validates those receipts and never traverses the private root in the new captured path. The parent controller separately requires both actual RPC observations in its own state, so forged actor callbacks do not establish authority. Root checks repeat before seal, after adoption and before completion; a journal observation binds the result. No attempt or reservation is created. The approved v3 exclusive attempt-creation, pending-intent, receipt and exact-version rules remain unchanged. Root-only observer source is excluded from worker credentials.

New observer path walking closes registered descriptors even if accounting fails immediately after open. The initial failing exhaustion observation is retained. The generator's legacy default checks remain unchanged; no failed-root-observation fallback exists. See ATTEMPT-TRUST-MODEL.md for race limitations and INDEPENDENT-REVIEW-REQUEST.md for acceptance criteria.

## Qualification evidence

Fresh full synthetic run: 939 test executions, 938 passes, 1 skip, zero failures/errors, 33 suites. Counts include overlapping inherited assertions. New tests cover root receipt binding, early/legacy RPC rejection, replay, wrong operation/path/auth/capture identity, forged actor receipts, late occupied paths, symlinks, mount/root substitution, revocation, exhaustion and cleanup. Existing 8191-entry scale, 36-release and 28-distribution contracts remain covered. Source-state hashes were verified unchanged across the run.

The root completion fixture now explicitly retains root:root 0700 attempt storage, removing the previous ownership workaround. Actual privileged validation is PENDING: 28 disposable tests prepared (completion2, new root-private attempt cases6, existing boundaries4/session1/adoption15). No new actual-root pass is claimed until operator evidence returns. Parent's prior 22 passes do not establish this repaired candidate's qualification.

Inert systemd profiles passed static syntax verification. No services were started and actual systemd delivery remains UNVERIFIED. The age skip is unchanged; prior supplemental review demonstrated equivalent real-age synthetic encryption with /usr/bin/age1.1.1, but tool/version/skip acceptance remains an independent reviewer decision.

## Preservation and remaining boundaries

The complete sealed parent and all original approved runner/helper source copies were reauthenticated unchanged. Installed components, production permissions, repository, DB, old operation and historical evidence were not modified. No production capture, attestation, live authorization, transport attempt, B2 request, encryption of production data, restore, service or timer action occurred.

No new resource limit or timing window is introduced: root checks charge the existing shared context; 64-descriptor and 240-second maximums, source60-second/capture300-second constraints and original T+900/T+3600 transport windows remain. Negative observations are not atomic reservations; the separate unchanged v3 exclusive transport attempt guard remains the final concurrency boundary.

## Independent acceptance disposition

Implementation and synthetic testing: PASS. Actual privileged repair validation: PENDING. Root staging: NOT PERFORMED. Independent exact-candidate acceptance: NOT GRANTED; the implementing assistant cannot self-certify independence. Request an external reviewer decision bound to this candidate's final manifest, all diffs, parent finding and new root evidence. Do not reuse prior approval records for the new hash.

Next action: authenticate and run the new durable /home/atlas/apps/Sysethic/se-attempt-retest.py disposable operator audit. It runs 28 synthetic privileged tests, verifies protection, and returns sanitized failure logs. Root evidence uses verified sticky /var/tmp; the audit and candidate remain in the workspace. After root success, submit this exact candidate for independent acceptance. Systemd rehearsal, production preflight/attestation, Gate1, Gate2 and restore retain separate approvals.

Overall status: READY FOR PRIVILEGED RETEST AND INDEPENDENT REVIEW PREPARATION. Production remains HOLD.
