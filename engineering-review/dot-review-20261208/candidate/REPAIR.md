# Capture composition r2 deadline repair

Parent r1 manifest: 1dc10869907134ccf6a78e52dd38a11c19f8692f3d031216f4b80b9870dcf60f.
Parent privileged evidence: c0e993c7cf180b0c9a332973dab1d8652f702bc747770632c6800f3d79ca55a2.
Separate adversarial review: /tmp/sysethic-capture-composition-review-va8bzmrk/REVIEW.json, manifest 0c92c6289ef19e9965f358083e844646b1f42a4c0e05bd8fd5763200b5dc4ccb.

Two medium-severity deadline gaps were reproduced against hash-matched r1. Expired operations reached a synthetic native backup call; fixed unit-relative timeout validation did not bind execution to the earlier root deadline. Subsequent checks prevented acceptance, but did not prevent work continuing beyond the envelope. r1 and its evidence remain unchanged.

## Narrow corrections

- The native backup wrapper checks its trusted operation guard before entry, before and after each progress callback, and after native return. It still calls the original callback with unchanged SQLite arguments, preserves its own 120-second limit, and never repeats a native backup. Partial evidence is retained.
- OperationBudget has a read-only absolute deadline property and a reduction-only deadline method. Immutable resource profiles remain immutable. Integer nanoseconds avoid float JSON and deadline-rounding ambiguity. Moving a start value forward cannot extend the stored ceiling.
- The private capture ticket format is now sysethic-capture-session-v2. It carries the root duration as well as the original start; workers inherit the stricter deadline without changing counters or profiles. The backup manifest and v3 transport contracts do not change.
- Worker guards also check the exact ticket digest and authorization expiry. No root service query is added to every SQLite page callback.
- Unit properties can be generated from the authoritative budget, reserving a 30-second startup/control allowance. Runtime validation checks the actual ExecMainStartTimestampMonotonic plus configured start timeout and the 10-second stop grace against that same absolute deadline. NotifyAccess must be none. The static profile still executes /usr/bin/false and is not a launcher.
- Loading the pinned helper receives a conservative fixed 256-KiB metadata, 32-directory and 8-temporary-descriptor reservation. Only released descriptor capacity is refunded.

## Verification and limitations

Ten focused deadline tests cover both original probes, expiry during native progress, original callback preservation/failure, post-return checks, no retry and reduction-only deadlines. Session and profile regressions cover reduced root duration, oversized duration, delayed unit start, stop grace, notification extension and exhausted startup time. All original bounds, authorization scopes, UID/GID, path, helper, interpreter, namespace and source checks remain.

The first repair run attempted to assign an immutable budget profile and was rejected. That failed log remains preserved; the final implementation uses a reduction-only deadline instead. No profile setter was introduced. No production operation or runtime unit was retried.

Progress callbacks cannot preempt an uninterruptible native syscall. Actual sandbox timeout/termination, journal correlation, resource peaks, code/ticket delivery and cleanup still require the separately accepted runtime rehearsal. The production launcher and qualification/specification composition remain gated and uninstalled. Filesystem verification remains non-atomic; no immutable deployment or restored-state race exclusion is claimed.
