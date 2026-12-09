# Root-owned engineering staging preparation — NOT EXECUTED

Target: /usr/local/lib/saaoe/manual-qualification/coordinated-workflow-gate-readiness-r3-20261209
Pending: /usr/local/lib/saaoe/manual-qualification/.coordinated-workflow-gate-readiness-r3-20261209.pending
Source: /home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/candidate-journal-age-r3
Candidate manifest: 8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58

Purpose: create only a new root-owned private engineering copy. This is not installation, attestation publication, runtime execution or production authorization. Explicit operator authorization is required before root execution. No staged code, tests, Git, systemctl, database access, encryption, transport or network is executed. Reads are limited to pinned source data, trusted Python and four protected hash anchors. Existing final or pending entries cause a stop without overwrite, permission repair, removal or retry.

The workspace source is untrusted: top directory atlas1000:1000 mode0775, internal directories0700, files0600. Source-only precheck initially rejected an assumed0700 top mode; unsuccessful observation is retained separately. The revised policy records exact measured0775 without changing the source. Every source byte is independently hash-pinned before creating root storage. Mode0775 never grants authority. Root parent chain must be root-owned and not group/world writable. Destination directories0700/files0600 are newly created root-owned objects, never relaxed.

No-follow descriptors, mount checks, finite cumulative budgets, exclusive creation, file/directory fsync and renameat2(RENAME_NOREPLACE) publication are required. Content and parent identity are checked before and after publication. Four protected helper/history hashes are checked before and after. Any failure retains new private partial state and returns HOLD without automatic retry. Root-created directory identities are checked against post-mkdir observations before use. No atomic filesystem snapshot or defense against arbitrary concurrent privileged mutation is claimed.

Bounds:415 components plus manifest;2048 manifest-entry cap;8MiB per component;64MiB collected data;160MiB cumulative data/proc-metadata reads;4096 entries per namespace pass;16 levels;65536 cumulative traversal/metadata visits;240-second checked deadline. Depth and descriptor structure stay below64 open descriptors. Synchronous I/O may stall; this is not verified runtime cancellation. Capacity is checked before creation against f_bavail,10% filesystem reserve and rounded file allocations plus8MiB overhead; existing ext4 reservations are not changed. The actual pinned source is about5.8MB, well below caps.

Fresh author tests:35 passes, zero failures/errors/skips, disposable atlas-owned fixtures with mapped destination owner policy. They are not actual root provisioning tests. Raw tests.log retained. Actual source-only read check passed416 files, with no root storage creation or candidate execution. The accepted953-test r3 candidate is byte-identical and unchanged; these are separate staging-helper tests and do not alter its review identity.

Separate technical review of this helper is requested. After approval, present the exact helper digest and target path to the operator. Do not execute before explicit authorization. After authorized success, independently reauthenticate root staging, then prepare separate synthetic systemd rehearsal authorization and independent runtime acceptance. Gate1/Gate2 stay HOLD.
