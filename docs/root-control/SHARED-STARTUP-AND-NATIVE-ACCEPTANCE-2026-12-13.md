# Shared execution startup, recovery, and native acceptance (#64)

This supplements and supersedes startup/recovery portions of
SHARED-COMPILATION-2026-12-11.md. Preserve the single-import SharedStore,
delta cursor, canonical package-result-v1 inventory reference and logical
copy/sync/Info accounting. Do not change the retained compiler or start XCB
on the basis of this source candidate.

## Installation and selection (owner only)

Default existing daemon behavior is isolated-only if all three fixed
shared configuration/state paths are absent. No automatic grant, no
automatic capability, and no producer-selected configuration path.
A missing configuration with installed shared state is a startup error
(not a downgrade to an unfenced old daemon). Retain recovery mode even
after all protected filesystem bytes have been released.

Install only after the exact Root-control/Box-control/Image-build source
tuple and installer package closure have been independently accepted.
The owner first excludes other privileged writers, legacy daemon/socket,
direct PID1/SSM, and competing Project/STATE/mount writers. Use a dedicated
disposable compiler Project and a separately authorized maintenance
window; preserve installed original runtime and rollback receipt. The
source change itself authorizes neither service selection nor start.

Fixed root-owned paths (create explicitly, fsync directories, no symlink
or writable ancestor; never repair/substitute an existing foreign path):
- /var/lib/zog/shared-build-resources root:root 0700 (distinct from ordinary
  /var/lib/zog/build-resources)
- /var/lib/zog/shared-build-approvals root:root 0700 (grant and mount anchors)
- /etc/zog/shared-execution.json root:root 0600, single-link regular file.
  Exact JSON {"schema":"zog-shared-startup-v1","mode":"recovery"} or
  {"schema":"zog-shared-startup-v1","mode":"enabled"}.
  Install atomically using same-directory temporary file, fsync file,
  rename, fsync parent. No request-time change; restart under owner fence.

Recovery mode has no capability advertisement, accepts status, exact
cancel/cleanup, workspace/root release and exact already-applying delta
roll-forward, refuses new opening, preparation/start and new integration.
Ordinary mutations resume when no retained/unresolved shared root/anchor.
Recovery-only Box public facade remains gated; use reviewed exact
privileged recovery operations through the authenticated selected peer if
needed, not ad hoc edits. Enabled mode is the explicit activation decision
AFTER independent source review and authorized disposable acceptance.
It requires running selected JournalBarrier and cgroup v2, and advertises
the existing five feature tokens only to a selected nonroot Project/peer.
Do not flip global CAPABILITY_COMPLETE or Box CLIENT_COMPLETE in production
as an unreviewed workaround. Default source constructor remains gated;
fixture-only gate override is not installed configuration.

The owner prepares canonical full open request from independently approved
pipeline/attempt, root ID, compiler generation and manifest identity,
integrity policy and package order (not an unreviewed caller proposal).
Observe exact canonical Project, STATE storage, generation inode and
manifest bytes under owner writer fence. Grant filename:
sha256(canonical Project path UTF-8)-<root_id>.json under approvals.
Exact root:root 0600 single-link regular JSON:
  schema = "zog-shared-execution-selection-v1"
  project = canonical absolute Project
  peer = [numeric uid, numeric gid] (trusted socket role, actual SO_PEERCRED)
  selection = full approved canonical open request (exact logical digest)
  project_backing = backing_identity(Project, peer)
  state_backing = backing_identity(Project/"state", peer)
  generation_inode = [st_dev, st_ino] of independently selected generation root
backing_identity fields: inode=[dev,ino], mount_id, major_minor, root,
source, fstype, boot_id; obtain with source helper shared_execution.backing_identity
in reviewed trusted installed Python in the daemon/PID1 mount namespace.
Verify exact manifest identity via bounded descriptor-safe read_json and
canonical digest against approved value, not an automatically accepted
new digest. Compare directory inode via held directory descriptor on exact
approved STATE mount. Operator independently verifies path and selected
grant against prior records; no RPC creates grants, no automatic approval
from caller metadata, no path override from environment or RPC. Publish
grant via same-directory exclusive 0600 temp, file and parent barriers;
never overwrite a different retained grant. Retain it and original
STATE backing through final reclamation/readback. Boot-bound mount
identity changes on reboot: HOLD, independent owner reconciliation and
explicit new binding review required. Never adopt unknown live jobs,
recreate an attempted start, or silently reauthorize after reboot.

Main uses configured_daemon with fixed paths and the same ordinary and
shared manager/barrier. Long-lived approvals/daemon.lock exclusive
flock (root:root 0600); reject competing configured daemon before socket
serve. Existing legacy daemon does not honor lease: external writer
exclusion mandatory. Daemon and PID1 must share mount namespace; check
/proc/<MainPID>/ns/mnt and /proc/1/ns/mnt actual identities, not merely
PrivateMounts=no. Do not configure private mount namespaces or
sandbox directives that create a different namespace. Existing selected
socket/GID settings remain, trusted controller group only, no caller
UID/GID selector. The normal inherited isolated peer contract is unchanged.

## Fence and recovery

Keep conservative global privileged mutation exclusion while any shared
root is retained/unresolved, including unfinished metadata publication or
orphan anchors. Raw mount/unmount and ordinary application/build/workspace
mutations can alias selected storage; no independently approved disjoint
Project authority currently exists. Do not allow a second Project writer
based only on different path/name. Read-only logs/observations/inspection
remain available; ordinary mutators resume after release. This is a
deliberate dedicated-compiler deployment restriction, not a general
multi-tenant concurrency feature. No whole compiler walk or content
verification at admission: protected directory/metadata records,
mount table, ordinary registration and PID1/cgroup records only.
Use producer Project lock plus independent external writer fence; service
unit and cgroup absence must be proven, not inferred from local deletion.

Cancel exact job token with expected_invocation_id=null only where no
protected start_attempted exists. Cancellation persists a non-success
tombstone even when prepare never occurred, rechecks actual unit/slice/
cgroup absence, retires anchored-but-unstarted workspace bindings, and
refuses subsequent prepare/start. Exact historical observe adds
cancelled_before_start=true, preparation_absent=boolean,
start_attempted=false, process_cleanup_complete=true, terminal=
{success:false,reason:"not-started"}. Cleanup idempotent true. No fake
exit code, no preparation/import to cancel. Attempted starts remain
uncertain until actual bound invocation/terminal evidence; never resend.
Null cancel of an attempted start is refused. Lost reply reconciles exact
retained state. Box checkpoint-only cancel API preserves local original
intent and releases local job after authoritative proof.

Opening abandonment: exact abandoned release request after original
approved open intent; if no opening record exists, only a missing/empty
protected root directory or known root-owned partial record temp files
are allowed. Unknown content or mounts HOLD. No compiler open/copy; create
durable release tombstone from original independent grant. Partial import
with retained opening record uses same release and actual footprint cleanup.
Original open remains unresolved (no false ready), no replay even if no
successful import occurred. Keep original open intent and release receipt.
Use Box shared_abandon_open; local absence-only legacy disposition is
not sufficient for the final privileged contract.

Root status for mere absent root intentionally has cleanup_verified=false
and footprint_absent=false: no durable retirement prevents replay yet.
For released root, require exact authenticated binding, pending=null,
all retained jobs process_cleanup_complete/resources_released true,
protected root/delta, anchors, mounts, service/slice/cgroup and ordinary
Project footprint absence. Both booleans true plus Box local terminal
ledger and producer exact attempt/reference/writer checks are sufficient
to reclaim *disposable* attempt/rootfs bytes through reviewed Image-build
PR41. No protected ledger, grant, job/lifecycle metadata deletion needed.
Retain result.json and receipts through pending inventory-reference
reconciliation; preserve published compiler and other generations,
source provenance and any live references. Recheck under same producer
reclamation fence before removal. Historical root/job receipts survive
disposable removal. No physical ledger garbage collection gate for XCB.

## Actual systemd 252 disposable acceptance (Root-control Work)

Host-install Work supplies reviewed install/rollback bytes, Python/runtime
and static helper hash, actual effective unit/drop-ins and root-owned
config/grant paths. Host-deploy Work supplies dedicated disposable Host,
SSM/other writer exclusion, actual selected Project/STATE and capacity,
manager/kernel identity, startup and stop/rollback authorization. Neither
may act on the retained compiler under this source handoff. Record exact
reviewed Root/Box/Image revisions and installed file/launcher digests.
No XCB or real compiler needed for the initial acceptance.

1. On disposable Host independently confirm actual systemd 252 (not a
   spoofed version), cgroup v2 io controller, PID1 mount namespace shared
   with daemon, root control Unix peer identity and selected nonroot
   UID:GID. Existing journal-wait C helper refuses UID0; use the actual
   intended nonroot compiler owner. Do not broaden helper or peer policy.
   Build the pinned static helper from src/zog/root_control/native/
   journal-wait.c or use reviewed installed binary; verify hash, owner,
   executable mode, no ELF PT_INTERP, no writable ancestry.
2. Set existing ROOT_CONTROL_JOURNAL_BARRIER=1 in reviewed service config.
   Broker fixed /var/lib/zog/journal-barriers and
   /run/zog-journal-broker/socket, helper /usr/libexec/zog/journal-wait.
   Verify actual kernel SO_PEERPIDFD (socket option 77) supported and
   original peer pidfd remains live, no numeric-PID fallback. Broker
   authenticates exact ControlPID, nonroot UID, stop-post SubState,
   transient unit, boot and InvocationID before host journalctl --sync.
   Helper deadline 2s, host sync <=0.8s, termination grace >=3s.
   If kernel/broker unsupported or status unconfirmed, HOLD; do not
   disable journal barrier to obtain a passing native result.
3. Stage tiny disposable compiler generation and selected grant; start
   configured runtime under separate approval. Verify capability exact
   five tokens only for selected peer, foreign grant/peer and raw path
   substitution refused. Ordinary defaults still work on an unconfigured
   disposable instance. Run reviewed two/eight-package fixture (same
   actual daemon/Box facade, actual systemd 252); verify compiler import
   count=1, logical bytes read/written equal compiler size, zero
   development hash bytes, only package deltas thereafter, final I/O
   evidence. Use actual literal dollar argv through legacy ExecStart
   a(sasb), not ExecStartEx; same legacy ExecStopPost hook. Verify
   original argv via /proc, numeric User/Group, RootDirectory protected
   root, both anchored guest workspaces, read-only sandbox, PrivateNetwork,
   PrivateDevices/Tmp, limits, NoNewPrivileges and capability zero.
4. Verify actual synchronized journal receipt with exact job/boot/
   invocation, BindReadOnlyPaths/ExecStopPost and original journal
   attribution; wrong process/token/invocation refused. Retain job
   slice IOAccounting and sample before cleanup; distinguish unavailable
   service/slice counters from measured zero. Exercise lost terminal
   reply/daemon restart with verified broker exit evidence and shared bind,
   accounting, limits, slice and stop-hook identity; if service absent and
   evidence insufficient HOLD rather than infer success. Unknown attempted
   start never replayed. Test cancellation before prepare/after prepare/
   before start, interrupted initial import explicit abandonment, exact
   applying delta roll-forward and final release. Verify mount/slice/
   cgroup disappearance and original generation preserved.
5. Capture exact protected release, historical readback, local Box
   release and both cleanup booleans; remove only independently selected
   disposable fixture bytes, retain metadata and receipt hashes. Return
   actual systemd version, kernel/broker proof, identities, counts,
   timings and acceptance/hold. Stop/restore only through approved
   installer and Host-deploy path. No changes to retained compiler or
   automatic activation on native test completion.

Hosted systemd259 exercises actual nonroot configured startup, real static
helper and authenticated synchronized broker receipts, plus two/eight
package and cancellation/recovery fixtures. Native systemd252 and
protected installer/reboot/Host writer fence still need independent proof.
No source candidate can certify that native state.


## Terminal root status after retiring an opening grant

Only `shared_compilation_root_status` can inspect a durably released root
without a current execution grant. The same authenticated Project/peer,
canonical opening and release receipt, retained integration/job history,
and actual absence of execution resources remain required. A missing grant
or missing root directory alone does not prove release.

Preserve the original protected grant bytes under the same canonical
`SHA256(Project)-root_id.json` basename in the fixed sibling directory
`/var/lib/zog/shared-build-approvals-retired` (root:root 0700, original
regular files root:root 0600 and single link, no mounts or symlinks).
Under the existing independently authorized administrator/approval lock
and external writer fence, move only exact grants already proven released;
retain previous audit reports and original hashes, refuse collisions and
synchronize both directories. If original grants were previously archived
elsewhere, the administrator must place exact verified copies in this
protected archive without modifying historical contents or creating any
active grant. The daemon never creates or writes the archive. Missing or
ambiguous original evidence is a HOLD, not permission to reconstruct it.

Historical status validates stable Project/STATE inode and backing identity
against those original bytes, which also bind the exact historical compiler
identity and manifest. No historical compiler filesystem read or content
verification is needed for terminal status (this is not compiler admission).
Boot ID and mount ID may differ across reboot; same-boot mount substitution
is refused. If stable backing cannot be established, HOLD. No historical
grant participates in capabilities, opening, jobs, operation-status or
mutation authorization. A successor opening still needs its independently
approved current grant.
