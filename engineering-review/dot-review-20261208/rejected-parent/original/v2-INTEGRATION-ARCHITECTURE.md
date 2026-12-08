# Coordinated workflow integration v2 — production HOLD

## Explicit authorization and architecture

`dispatcher_entry.py` is offline by default. A future invocation requires a fresh
isolated (-I) root interpreter, clean allowlisted environment, exact root-owned
staging location, externally approved package-manifest hash and an independently
approved root authorization-file hash. No production authorization is provided in
this package, and no production operation specification has been constructed.

The only dispatch scope is `one-capture-local-qualification-and-specification-only`.
The root authorization has exactly: format, operation_id, scope, authorized_at_utc,
expires_at_utc, uploader_key_name, uploader_key_id_sha256, uploader_expiration_utc,
service_invocation_id, source_binding_verified_at_utc. It is a private root:root
file at the fixed authorization root named `<32-hex-operation>.json`. Grant life
is at most 300 seconds. Source-binding verification must be within 60 seconds
before grant. Uploader metadata must leave at least 7200 seconds. No application
key/token, executable, unit, helper, source path, bucket or prefix is an input.

Fresh active-database identity must have been independently authenticated by the
root preflight authorizer. Dispatch binds that attestation to an unchanged running
service InvocationID, live source device/inode/owner/mode, clean pinned deployment
and installed helper hashes. It does not read production environment contents into
a process which will fork an actor. An incorrect root-issued attestation is not
corrected by these checks; authentication of the preflight is an explicit gate.

The exact approved executable argument remains /opt/saaoe/venv/bin/python. Its
resolved system CPython binary must be root-owned and non-writable by group/world;
its observed path/hash is held constant throughout dispatch. The actual virtualenv
resolution was inaccessible to this agent and remains an authenticated-preflight
check. A compromised same-UID mutable runtime is not fully isolated by pathname
checks; independent review must assess that deployment trust assumption.

## Fixed unit policy — proposed, not installed or production-approved

Capture: `saaoe-qualification-capture.service`.
Verify: `saaoe-qualification-verify.service`.

These are fixed transient-unit candidate policies, requiring independent approval
before future production authorization. They do NOT replace or modify the existing
saaoe-backup.service. That service writes directly to the final backup root and
cannot implement qualification-before-publication unchanged. The new candidate
invokes only the pinned installed recovery helper with exact `backup` arguments,
and directs output to the operation's private capture directory. Neither new unit
has been installed or invoked against production during this repair.

Capture runs as saaoe with no privileges, private tmp, system/deployment read-only,
.env inaccessible, AF_UNIX only, and write access only to private capture storage.
Its output is explicitly JOURNAL, not --pipe: private publication must be retained
in journald. Verify uses a separate fixed unit, isolated temp/network, production
data/config/offhost storage inaccessible, and only the helper's `verify` command.
Units have 180-second RuntimeMaxSec; launcher waits are bounded at 200 seconds,
output at 1 MiB, command cleanup at 2 seconds. Service cancellation may be uncertain.

## Root/actor state and lifetime

The root controller owns an exclusive retained dispatch lock, private one-shot
operation intent and the conservative UTC start recorded BEFORE preflight/fork.
Incomplete prior dispatch records, orphaned qualification workspaces and pending
snapshot stages block new capture. No replacement snapshot, reset, migration or
retry is implemented. A current operation guard is never reused.

A single-threaded controller forks the actor after trusted libraries are loaded.
The actor closes unrelated inherited root FDs, detaches stdio, drops supplementary
groups/GID/UID and re-arms/verifies Linux PDEATHSIG with pidfd/getppid race checks
after credential changes. It clears environment and uses a safe working directory.

Bounded AF_UNIX RPC admits only PREFLIGHT, BINDING, RECIPIENT, HELPERS, CAPTURE,
JOURNAL and VERIFY, with exact shape/arity, 32-request maximum, 1 MiB frames and a
600-second session budget. CAPTURE and VERIFY are ordered and single-use. A failed
capture remains pending; no later verification or second capture can proceed.
TRANSPORT/EXEC/SHELL/RETRY/RESTORE are not RPC methods. Closing the socket revokes
future root requests before kill/wait; root process and worker cleanup are bounded.
Already dispatched manager jobs may complete after controller death. The persistent
guard blocks downstream progress and repetition; do not claim remote cancellation.

The root launches fixed commands, owns journalctl and independently correlates the
capture BEFORE replying. It independently verifies the private bundle and retains
pre/post artifact hashes. After actor publication, root rechecks receipt path/hash,
operation, exact final bundle, conservative start/completion, trusted journal and
verified artifact bindings before any privileged specification adoption.

The actor runs the producer/generator with public metadata only. Qualification is
exclusive and fsynced before final RENAME_NOREPLACE. No final published bundle is
modified. Private and final publication observations are distinct, not invented
exact SQLite API or atomic-rename timestamps.

## Specification authority and UID/GID handoff

Draft: fixed actor root `.qualification-drafts-v2/<operation>/operation.json`.
Root authority: fixed root-private `coordinated-specifications-v2/<operation>/operation.json`.
Actor inbox: fixed actor root `.qualification-inbox-v2/<operation>/operation.json`.
All are new namespaces; no source or destination path is chosen by an actor frame.

`seal_actor_specification` reads the actor draft through directory FDs with
O_NOFOLLOW, checks owner AND group, mode 0600, one link, stable identity/content and
approved hash. It runs v3's extracted pure parser/semantic/bundle validators,
stricter typed qualification checks, root-observed artifact/start bindings and
freshness before copying exclusively into root authority. Root:root 0700/0600
ownership is retained for v3's entry specification.

`handoff_to_actor` accepts only that exact root-owned source. It repeats all checks,
creates only the operation-derived inbox exclusively, writes through anchored FDs,
rehashes bytes and uses fchown on newly created FDs only. It detects replacement of
opened directories. The delivered copy is saaoe:saaoe 0700/0600 and explicitly NOT
AUTHORITATIVE. It may be changed by its owner without changing root authority.
No arbitrary file replacement, source chown or path fallback exists. Lexical ..,
/./, duplicate separators and symlinks are rejected; roots are fixed allowlists.

The pure v3 validator functions are AST-identical extractions with provenance from
approved v3 7663b873...98697, not a modified runner. V3 must independently parse and
validate the root specification again when separately authorized to execute.
This dispatcher NEVER starts transport. Independent restore and scheduling remain
separate approval milestones.
