# Independent review request — Gate readiness r2

Disposition: PENDING. Engineering test execution is not independent acceptance.
No production execution, installation, attestation publication, capture, transport or restore is authorized by this package.

Authenticate SHA256SUMS and SOURCE-MANIFEST.json; verify the parent manifest and complete SOURCE.diff. Review every changed production-facing component, generated credential entry and build dependency. The Git branch/commit identify provenance; these /tmp changes have no new Git commit. Root staging must be a separate exclusive copy, never an overwrite of prior packages.

Review priorities:

- Captured-only qualification never invokes another capture. Root-authenticated journal observations, original timestamps, exact authorization interval and source invocation must precede qualification, specification generation and existing privileged adoption.
- Completion journal is no-replace, hash chained and fsynced. Pending, interrupted, inconsistent, duplicate or unknown operation states prohibit acceptance and retries. Root runtime observations are not independent acceptance records.
- Same original absolute 240-second deadline and cumulative budgets survive subprocesses and phases. Review the proposed finite metadata increase to 512 MiB (128 MiB root, 384 MiB worker), the 160 MiB worker phases, and reservations. Descriptor limit remains 64; actual aggregate usage needs runtime measurement.
- Root finalizer's six capabilities (CHOWN, DAC_OVERRIDE, FOWNER, KILL, SETGID, SETUID) are a new explicit review condition. Native SQLite/archive verification runs in a capability-free isolated service using only a private read-only copy. Check bind mounts, credentials, Yama prerequisite and sibling-process protections.
- Persistent libsystemd RefUnit connection is a new native ABI dependency. Review pinned library, fixed bus address, authenticated manager owner, exact unit/PID/invocation, lifetime and cleanup. Symbol availability and fake-client tests do not establish runtime correctness.
- SafePath validation facade preserves original v3 validation code objects and schemas; review descriptor traversal, size caps, file mutation detection and private globals. Approved transport runner is unchanged.
- Root capsule delivery, actor FD inheritance, exact deployment identity, source service invocation, authorization scopes and operation transitions must reject substitution before privileged effects.
- Independent implementation acceptance, runtime acceptance and fresh operation preflight are mandatory barriers. No code in this package can generate reviewer acceptance. Missing production attestation and approval records must fail closed.
- Review retained failed experiments and fixture-only adaptations; do not count inherited tests as independent reproduction or unique security claims.

Required decision: APPROVE EXACT CANDIDATE or READY FOR TARGETED REPAIR or HOLD, binding the final SHA256SUMS digest. Approval does not authorize sandbox execution or production operations.
