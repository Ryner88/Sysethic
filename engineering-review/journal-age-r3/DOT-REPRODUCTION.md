# Dot independent reproduction request — NOT ACCEPTED

Authenticate the final r3 SHA256SUMS before executing code. Do not use old candidate pins for r3.

Inspect PARENT-TO-R3.diff, CHANGED-FILES-R3.json, REPORT.md, components/completion_journal.py and tests/test_completion_journal.py. Inspect the installed-tool assertion in tests/fixtures/tests/test_offhost_recovery.py.

Use a disposable unprivileged checkout with the pinned system interpreter and no production paths or credentials. Run:

```
/usr/bin/python3.12 -I -S -B tests/test_completion_journal.py
/usr/bin/python3.12 -I -S -B baseline_tests.py helpers
```

Reproduce the original marker substitution against r2: create its Durable test fixture, publish a valid complete journal, replace complete.json with {}, then call verify_complete with the original report. r2 accepts; r3 must reject. Also patch os.fsync to raise during reader verification; r3 must reject. Reproduce record, directory and parent sync failures, malformed/oversized marker, hardlink/symlink substitution, namespace/content mutation, and actual child process exit between rename and directory sync. A valid visible journal is acceptable only after all fresh verifier syncs succeed. Never present process-exit injection as a hardware power-loss test.

Independently run the pinned installed-age test, verify the exact executable and record version/identity. The r3 test must run rather than skip. Its scope is synthetic encryption; separately decide tool/version acceptance and note untested decryption/recovery.

Record exact interpreter/tool hashes, candidate hash, commands, observed totals, failures, skips and evidence hashes in your independent report. Decide findings and residual risks. Existing engineering results are not independent execution. Do not approve absent root staging, systemd runtime or production readiness merely because synthetic tests pass.

No production, systemd, B2, credential or restore operations are authorized by this request. Actual root fixtures require the separate pinned operator driver and approval. Return a technical implementation decision with explicit outstanding operational gates. Gate 1 and Gate 2 remain HOLD.
