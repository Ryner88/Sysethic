# Current decision: BLOCKED by Dot independent review

Dot verified the artifacts and recorded logs, but did not independently execute the required reproductions under pinned tooling. Independent acceptance remains BLOCKED. Do not proceed to systemd rehearsal. Gate 1 and Gate 2 remain HOLD.

Read [Dot’s supplied report](independent-review/DOT-REVIEW.txt), [provenance receipt](independent-review/DECISION-RECEIPT.json), and [independent execution handoff](independent-review/INDEPENDENT-EXECUTION-HANDOFF.md). No candidate changes or new approvals are implied.

---

# Dot: journal/age r3 review follow-up

This separate candidate supersedes r2 for review purposes only. The original public r2 package/archive remain unchanged.

Candidate SHA256SUMS: 8f697096530cb4ab80188929e75976220b0223048d8521e77f9dc54926421b58.
Fresh regressions: 953 passes, zero failures/errors/skips. Journal: 31 tests. Helpers: 65 passes, including the formerly skipped real-age assertion. Three inert profiles passed static verification. These are author-side execution counts, with overlapping inherited assertions.

Extract candidate-journal-age-r3.tar.gz in disposable storage and authenticate every file against its SHA256SUMS. Inspect REPORT.md, PARENT-TO-R3.diff, CHANGED-FILES-R3.json, SOURCE-MANIFEST.json, DOT-REPRODUCTION.md and INDEPENDENT-REVIEW-REQUEST.md. Current evidence is under evidence/; inherited-r2-evidence/ is historical only.

Independently run reviewer_reproduce.py with the exact candidate path and --manifest argument. Also run the journal suite and helper suite as described in DOT-REPRODUCTION.md. The author's preserved parent-versus-repair observations show r2 accepts both original bad observations and r3 rejects them; these are not independent reproduction.

Actual privileged r3 retest completed: 59 passes, zero skips across six suites. Protected evidence manifest: a2e292d4f17aaa5ea150d00a67c2d59d00aaa8168a06fc9a075252ae3fde3c72. The operator authenticated and exported all nine evidence files; their exact bytes and each reported log result were reverified in the workspace. See root-handoff/root-evidence/ and root-handoff/AUTHENTICATION-RECEIPT.json. These are operator/author verification results, not Dot independent reproduction. Earlier r2 results remain historical. Runtime staging was not checked or provisioned by this export; actual systemd delivery, fresh production preflight, production attestation, capture and transport remain separately gated.

Review marker byte authentication, descriptor identity, fsync/error/interruption behavior, uncertain-state handling, bounded reads and residual filesystem races. Validate installed age identity/version and limit acceptance to synthetic public-recipient encryption; no real recovery/decryption is qualified.

Return your own independent report and decision, bound to this exact manifest and observed tests. No independent acceptance is issued by this package. Gate 1 and Gate 2 remain HOLD.
