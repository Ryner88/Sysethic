# Security review report — HOLD / targeted repair required

Exact candidate: /home/atlas/apps/Sysethic/engineering-evidence/gate-recovery-20261208/candidate-recovered-r1
SHA256SUMS SHA-256: de174cd4181d052b9e71c224382dae043454d1ce8d5d2860a97a20df4362ceaf
Review time: 2026-12-08T17:36:43.761619+00:00

## Independence and disposition

This is an author-side security assessment and evidence handoff, not independent acceptance. The same engineering assistant participated in the implementation; no independent reviewer identity or approval is fabricated. Independent reviewer sign-off remains outstanding. The confirmed blocking defect prevents recommending acceptance or proceeding to rehearsal.

## Authentication and scope

All 310 manifest-listed files and the exact file namespace were authenticated. Files are atlas-owned private engineering copies (UID1000, mode0600), not root-owned installed staging. No source file or sealed evidence was modified. Provenance binds the preserved capture-r2 package and recorded reconstruction; it is explicitly a new package, not a byte-identical recovery of lost r5. Current root-private privileged logs were not independently read: their manifest is operator-reported 0390d45a055e63086b59fb5bc019239062705ff78d88084c8fdd78de14b8a38e.

Reviewed entry/profile, caller/manager authentication, authorization separation, source-invocation/database identity, captured-only completion, durable journal, specification generation/adoption, descriptor publication, shared budgets, and frozen v3 transport source. This is not a claim of exhaustive formal verification or runtime sandbox acceptance.

## F-01 — MEDIUM severity, BLOCKING: service-account specification generation conflicts with required root-private attempt storage

Approved frozen v3 main requires ATTEMPTS to remain root-owned mode0700 (original/v3_transport.py:935-936). ATTEMPTS is /var/lib/saaoe-helper-rollbacks. Captured completion executes specification_generator.generate as UID996/GID987. That function line47 calls no_links on ATTEMPTS/fresh-transport-<op> and later repeats the occupation check at line52. The account cannot traverse a root-owned 0700 parent, so generation raises PermissionError even when the attempt is absent.

The 22-pass root fixture changes w.ATTEMPTS ownership to UID996/GID987 in tests/root_completion.py:22, masking this production constraint. The diagnostic root run previously supplied by the operator showed this actual child failure; the later fixture change made the test pass without resolving the runtime integration.

Fresh disposable reproduction: valid qualification + inaccessible attempt parent -> PermissionError before draft specification or attempt publication. Source assertions confirm both the production root-private requirement and the fixture's incompatible ownership change. These expected-rejection probes passing confirms the defect, not production compatibility.

Impact: Gate 1 cannot finish specification generation under the approved layout. Existing behavior fails closed; no privilege escalation, upload or data disclosure was demonstrated. Do not repair by changing production ownership, broadening permissions, moving the attempt root, or relaxing approved v3 checks.

Required isolated repair direction: keep the authoritative attempt root root-private. Move operation-specific absence/reservation observations into authenticated root code; bind the exact operation/path, evidence and shared budget to the actor through a reviewed interface. Recheck at root adoption and actual transport attempt creation; preserve no-replace and concurrency semantics. Do not let actor-supplied booleans establish authority. Tests must retain root ownership/mode and demonstrate successful actor generation, occupied-attempt rejection, race handling and no live attempt creation during Gate 1. A new candidate requires new hashes, regression qualification and review. No repair was made under this verification task.

## F-02 — LOW severity: skipped crypto test uses an obsolete temporary binary path

The unchanged helper test hardcodes /tmp/sysethic-age-test-v1.3.2/age and reports the real tool unavailable when that path is absent. /usr/bin/age exists, is root-owned/non-writable by group/world, is package-owned by age, and reports version1.1.1. Binary SHA-256: 529450dfeaf3055cb24d76789d0b1f5eb8cd23e03dc4add64f84776df1272b02.

Equivalent fixture passed with explicit /usr/bin/age selection. Only synthetic SQLite, release, configuration marker and ciphertext were used; public-recipient encryption only, no private age identity, retrieval or restore. Network/DNS connects were denied. Original sealed counts remain 905 passes/1 skip. Supplemental coverage removes the claim that no real encryption was tested, but does not silently change the skipped test, approve a toolchain version or qualify decryption/recovery. Independent reviewer must decide the tool identity/version and skip disposition.

## Controls observed, with limits

- Manager owner checks bind UID0/PID1; peer PIDFD/start ticks, UID/GID, cgroup, unit and invocation are checked. WireManager uses the corrected Service ControlGroup property. Actual new-candidate systemd delivery remains unverified.
- Root-controlled publication uses fixed roots, no-follow descriptors, exclusive publication and fsync. Durable completion journal and pending/uncertain states prohibit blind retries. Source identity and exact operation/scope checks are present.
- Metadata-only inventory, trusted interpreter isolation, Git executable-integration restrictions and streaming budgets remain in the reviewed sources. Runtime resource-policy acceptance and stronger atomic filesystem guarantees are not established.
- Frozen v3 binds uploaded ciphertext and completion IDs to exact fileId/bucket/name/length/hash/timestamp checks and durable protocol-2 intents/receipts. No B2 operations were performed. Real credential scope, availability and lifetime remain unverified.
- Root staging, true sandbox boundaries, original-window timing margins and fresh source binding remain acceptance gates, not inferred from 22 fixture passes.

## Decision

HOLD — READY FOR TARGETED REPAIR. No independent security approval. No systemd rehearsal, production preflight, attestation, capture, B2 transport, restore or scheduling is authorized by this report.
