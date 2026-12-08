# Independent metadata repair r2 review

Recommendation: READY FOR TARGETED REPAIR. Production execution HOLD. No candidate modification, deployment, live dispatch, authorization replay, production snapshot/specification, systemd job, credentials, B2 or restore was performed.

## Source and evidence identity

Staged candidate /usr/local/lib/saaoe/manual-qualification/coordinated-workflow-metadata-r2-20261115. Expected manifest 2bca6d68c8f08d899d54d66e41e27152d92dc79eb866b80a6b34e9311a91a5db. All70 manifest-listed source-mirror files independently verified against that exact digest. The operator's prior authenticated staging record establishes root-private ownership and all component identities; a fresh independent root authentication/diff/preservation/privilege collection is requested separately and remains PENDING until its output is received.

Expected retained privileged evidence /tmp/sysethic-metadata-r2-evidence-_u5x0hjb, manifest0aff80a83e328f41c0c96b7b83291da3bc0f5e0a5772138be12542ca63c4ced6. Parser c0f220e34828c479e6fd37b23dbf3a1ac79fb01d119847afcd1c3ccfbc84ff7e; dispatcher e0f2f181b9cc595376afb9aafb7d7a4b70e34104e10fea226edc1c522891be37; entry2d60acda9707ddcd34449d0fa13aa84ebc57313d411aec26cab6f66f625ec6ba. The capture adapter remains9620a8ecf9f9d9159040ba6fab2e7107de2caf036e39b6c3702eb108c391bcb4. No evidence hash is represented as freshly root-reverified before the operator supplies that result.

Reviewed sources: complete inventory_reader.py and capture_adapter.py; dispatcher interpreter/source pins, clean environment, source bootstrap, capture/verify invocation, root manifest comparison, journal and authorization boundaries; fixed dispatcher_entry.py; complete r1-to-r2 source.diff; unchanged contract/producer/adoption/path helpers; all new header/inventory tests and relevant interpreter/integration/transport/helper fixtures. Source changes since inventory-r1 are limited to header-accounting budgets, reader-source repin, fixed new staging path and tests/docs. Earlier inventory/interpreter changes are reviewed as part of the full candidate, not implicitly approved by accepting the small r2 diff.

## F-01 MEDIUM — inconsistent line tokenization bypasses budgets (blocking)

inventory_reader.py73 uses str.splitlines();74 checks those lines;75 feeds the original text to compat32 HeaderParser. str.splitlines treats U+2028 as a line boundary, while the email parser does not. A synthetic unstructured Summary value containing two U+2028 characters creates an apparent blank line for the accounting pass. Accounting stops at4 fields/4 physical lines, but the email parser continues parsing LF-delimited headers.

Independent probes accepted604 and2104 logical headers despite the512 logical and2048 physical limits, accepted1800 License continuations despite1792, and accepted a folded field over200000 bytes despite128KiB. All produced no email-parser defects and retained a valid synthetic Name/Version. The2MiB/file and aggregate caps still bound total input: this is bypass of specific security budgets, not unlimited input or demonstrated code execution. Fixed approved Name/Version semantic digests do not block injecting unused headers into an otherwise matching distribution.

Required repair proposal only: make accounting and email parsing consume the same explicitly defined CR/LF/CRLF framing; consistently reject or handle other separators; enforce all limits against the exact parsed header section. Add adversarial Unicode, CR-only, CRLF and mixed-framing tests. Do not merely special-case this payload. No repair implemented in this review.

## F-02 MEDIUM — service-writable Git configuration can execute code (blocking)

capture_adapter.py27-28 checks executable/command names but delegates Git using the service-owned repository configuration. A disposable .git/config setting core.fsmonitor to a synthetic local marker hook caused the hook to execute during the exact allowed git status --porcelain --untracked-files=no call. This reproduces with the workflow's minimal environment, HOME=/nonexistent and GIT_OPTIONAL_LOCKS=0. PYTHONPATH isolation and a fixed /usr/bin/git do not disable Git's own hooks/configuration.

In the proposed workflow this runs as saaoe inside its sandbox, NOT root; no privilege escalation or production exploit was performed. Nonetheless arbitrary service-writable code can run in what is represented as a trusted capture/inspection path, including code that could launch the rejected venv interpreter. Read-only filesystem restrictions and no-new-privileges do not prevent execution of an already-present hook. Network isolation reduces reach but does not establish code-free capture.

Required repair proposal only: explicitly neutralize fsmonitor and other relevant configuration-controlled execution for each delegated Git call, audit the complete permitted Git command/options/environment surface, and add synthetic marker-hook regressions. The existing root binding uses core.fsmonitor=false, but the capture helper delegation does not. This is inherited in the wider capture path and newly reproduced here; it is not caused by logical-header counting. No source or Git policy change is installed.

## F-03 LOW — final root-entry revalidation precedes second pass

inventory_reader.py102-114 validates root signature/entry set before second-pass file checks, then returns. read_inventory's final path reopening compares root device/inode/mount only. A synthetic new distribution injected during the first second-pass file read was not detected: returned2 records while a fresh read found3. This demonstrates a late mutation window. Existing before/after capture and binding rechecks, plus the expected inventory digest, reduce end-to-end impact; this does NOT demonstrate a completed workflow with corrupted evidence or an atomic-snapshot guarantee failure where one was promised.

Recommended tightening: repeat root entry/signature and namespace checks after the second pass, with deterministic late-add/remove/replace tests. This cannot provide an atomic multi-file snapshot or prevent changes immediately after return. No fix applied.

## Isolation and compatibility assessment

Verified binary selection, exact hash pins and Python -I-S import isolation are sound at the inspected source level. No application package/entry point/.pth code is imported by the metadata reader; executable/path-extending .pth files fail closed. Trusted source bootstrap carries only pinned qualification code, not metadata or secrets, and avoids requiring the actor to open private staging. Actual systemd command-length/sandbox execution remains unqualified. Overall code-free capture acceptance FAILS F-02.

The existing authenticated record reports exact28-record historical equality: Python3.12.3; raw names, versions, ordering; Flask/NumPy/pandas present; digest888b612ec8dc6f13a59609b6533c580f71814c2ad3f12a1f7229ced247ec61f3 and pinned manifest90a9d8eb2091bd89bcf6f55029916f3a4386ff52dac2cf07af5d9818c29515cd. Fresh independent root confirmation is pending. Counts alone are not used. The immutable application reference and synthetic ordering/version regressions pass. Compatibility of the legitimate NumPy/pandas shapes does not establish adversarial budget enforcement or package code authenticity.

## Independently observed tests

Candidate244 run,244 pass,0 failures/errors/skips. Helper65 run,64 pass,0 failures/errors,1 skipped because real age unavailable. The43 inventory,24 header-policy and15 interpreter tests overlap the244, not additional unique passes. Parent and controller crash/cancellation, journal/specification, fake-B2 readback and uncertain-state regressions are included. Fixed suite runner denies Internet socket connects and DNS in the test process;0 network attempts observed. Child fixtures and fake transports were source inspected; no provider-wide/network-namespace audit is claimed.

Six extra adversarial probes reproduce four budget bypasses, one Git hook execution and one late directory-addition omission. These are acceptance failures/gaps, not six passing safety tests. Marker scripts and metadata exist only in disposable isolated fixtures; no production paths or credentials were used. Actual privileged14-test rerun and fresh synthetic UID/GID metadata access are pending operator output. Prior14-test pass is provenance only, not a new independent rerun.

## Remaining boundaries

No production implementation is accepted. No independent application restore, runtime sandbox/bootstrap acceptance, distributed lock proof or power-loss durability proof is supplied. Metadata is untrusted package identity claims, not a signature of package code or native libraries. A malicious service user can cause denial of service. Preserve all staging and failure evidence. Fixes require separate authorization and new reviewed artifacts; do not rerun old Gate1 or silently modify r2.
