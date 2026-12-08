# Validation, risks and authorization boundaries

Production execution remains HOLD. All exercised snapshots, specs, receipts,
archives and fake ciphertext are disposable synthetic /tmp fixtures. No production
credentials/B2 endpoints were used. Approved v3/helpers and historical evidence
are unchanged. Root staging is copy-only with before/after preservation fingerprints.

The parent-death test fixture now writes/fsyncs complete PID bytes into an exclusive
private temporary file before publishing its marker by an exclusive hard link.
Assertions and timeouts are retained. Only the NEW test copy was changed; approved
v3 and prior tests are preserved. The scenario passed 16 repetitions across two
parallel processes; the 65-test v3 suite also passed with frozen fixture copies.

The initial 22-test integration run had 17 passes, one failure and four errors:
pure adoption policy attempted to stat the protected live production DB path.
That was an isolation/layering error. Lexical/schema checks are now pure; mandatory
root context owns live-source checks. No live DB content was opened. No assertion
was relaxed. Initial failures remain recorded in validation.json.

Current successful suites: workflow 43; integration 35; repaired-fixture v3 65;
recovery/retry/endpoint 46. A disposable unprivileged child also verified the kernel no-new-privileges flag.
Actual kernel UID/GID adoption is NOT counted: sudo
requires operator authentication and a user namespace was denied. The explicit
privileged probe refuses nonroot execution and is UNVERIFIED, not PASS. Its nine
prepared tests include root-source/actor ownership, actual user/group read access,
wrong source UID/GID/mode, substitution race, symlink/traversal/unauthorized roots,
occupied destination, changed bytes and injected transition failure. A positive
kernel execution still must be recorded separately before approval.

Privileged tests use only root-staged frozen fixture/helper source, not a writable
repository. An isolated interpreter, clean environment and root-owned temporary
working directory prevent test subprocess imports from an operator's working tree.
They do not invoke systemd jobs or production dispatcher methods. Only temporary
test data is chowned; the service-user copy is non-authoritative and root authority
is preserved. Never execute a writable review copy as root.

## Remaining gates / risks

- Independent security/functional review is pending for the new dispatcher, pure
  validator extraction, adoption and workflow. Neither successful tests nor root
  staging grants production authorization.
- Actual UID/GID transitions, privileged RPC supervision and actual systemd sandbox
  behavior are UNVERIFIED in this session. The proposed fixed transient-unit policy
  has not been installed/invoked or independently production-approved.
- Live journal trusted-field coverage and virtualenv interpreter resolution are
  unverified without root. Unsupported metadata or changed interpreter fails closed.
- Source-binding attestation is a fresh, independently authenticated root preflight
  requirement, bound to the same running service invocation. It must not be issued
  by blindly copying repository defaults. No dispatcher auto-authorization exists.
- Same-UID hostile mutation of deployment/runtime/data is not fully isolated by
  advisory locks and pathname checks. Privileged/root compromise is outside the
  guarantee. Root-to-actor data paths are FD-anchored; actor copies are not authority.
- Filesystem fsync/rename checks do not prove hardware power-loss behavior. A crash
  after rename without durable receipt remains HOLD and cannot be auto-resumed.
- UTC must remain trustworthy. One conservative root start is never reset; upload
  <=900 seconds and verified readback <=3600 seconds remain v3 enforced. No automatic
  replacement snapshot can make an expired workflow pass.
- Already-started systemd jobs or B2 requests can complete after controller loss.
  Bounded cleanup cannot prove cancellation or immediate uninterruptible-task exit.
  Pending protocol-2 states remain blocked; no retry/reset/migration is implemented.

## Future preflight and rollback (planning only)

Before separate production authorization: approve all source/package hashes and
unit policy; authenticate source DB path/device/inode and current service invocation;
verify helper/interpreter identity, deployment and health; confirm timer disabled,
backup/upload/deployment absent, storage/inode reserve and no pending local/remote
state. Have uploader/recipient/recovery identity ready before snapshot dispatch.
Provisioning, live B2 metadata, capture, transport, independent restore and scheduling
remain separately authorized operations. Never run a legacy package or old snapshot
through a freshness reset.

Rollback of this engineering milestone is simply non-use of the new staging package.
Do not overwrite/remove v1, v3, helpers, qualified bundles or their evidence. Preserve
partial staging on failure. After any future dispatch intent exists, retain all
private/final bundles, root intents, journal data, receipts, specs and handoffs;
never delete a guard or rename evidence to bypass a failure. Investigation and any
recovery of an uncertain operation require new, bounded authorization.
