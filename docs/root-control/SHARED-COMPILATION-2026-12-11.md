# Issue #64 — protected shared compilation storage candidate

Base 4d1e3c0e (frozen Fonts); producer 9175bacb / reviewed successor 74e59773, box-control PR25 a8745bd9. No existing build backend/daemon change. LIVE_ACTIVATION=false. SharedStore is an internal source implementation, not a supported RPC, capability or independently accepted controller pair.

One protected generation import, descriptor-relative nofollow traversal, DAC/mount ID, original stat and name checks; validate schema/kind/stage, canonical generation and manifest IDs. Full hashes inline with copy; development and development-final-sha256 metadata only. No hardlink aliases/xattrs/capabilities copied. Root-owned read-only modes match ordinary backend; logical inventory and actual inode tokens separate. Reserved dev/proc/sys/run/tmp directory-only rows omitted, fixed scaffolds created. Reject immutable content therein and package image-build mount paths. Review this deliberately conservative facility policy with producer before enablement. Input paths currently require Project mount; separate STATE backing needs explicit approved binding. No caller tree borrowed for execution.

Trusted adapter must independently authorize exact Project/generation/attempt and fence all writers, prove cross-store workspace overlap exclusion, and verify actual finite-job cleanup and successful terminal evidence. These callbacks are internal dependencies, not RPC data; tests simulate them. Unknown jobs cannot integrate. No actual finite-job routing yet. Workspace binds exact source/output paths/inodes, preparation, package order/prefix. Integrate checks released workspace, exact original result inputs/rows/identity, inherited replacement ownership and collision rules; deterministic Info union. Stage package bytes only, durable plan with old/new inode tokens, cursor, atomic per-path rename/unlink/rmdir and affected parent barriers. Exact applying retry uses staged bytes and retained result identity, no recopy. Initial interrupted import unresolved, never automatic full recopy; staging-only failure can explicitly abandon after proven quiet. Applying interruption requires exact retry. Final release durable tombstone and receipts. No recursive hash/sync of unchanged root per package.

Agree box-control #24 exact lifecycle receipt {request_id,root_id,state,binding:{project_root,uid,gid}}, digest of canonical sorted compact ASCII JSON. Internal status serializes with store-directory flock, no allocation or replay, small metadata barrier before terminal. Absent means no accepted effect in this protected store; pending means exact lifecycle same-ID retry supported (staging/applying/releasing); interrupted initial import or ambiguous record unresolved. Box client must support pending retry for lifecycle only, never uncertain job start. Historical ready receipt is not current admission. Separate proposed shared_compilation_root_status(project_root,shared_contract,root_id) returns compact state/prefix/pending/import_io/integrations/footprint_absent, not an execution or prune grant until actual job/mount absence and cross-store fence verified. Keep exact receipt schema; do not add metrics to producer receipt identity.

Propose separate shared_build_{prepare,start,observe,cleanup,cancel} envelope: shared_contract, project_root, root_id, workspace_id=first32(workspace-open request_id), workspace_request=full request_id, job_id; prepare/start carry ordinary finite request fields with build_root_id=root_id, source/output_workspace_id=workspace_id+'-source'/'-output'. Cancel carries expected_invocation_id. Collision check all job/workspace IDs; bind exact original request/peer before PID1, actual protected shared RootDirectory, original package binds, unchanged systemd252 limits/network/read-only/cancel/journal semantics. Record verified terminal and cgroup I/O before cleanup, unknown result HOLD integration. No ordinary build_register. Coordinate exact adapter, protected authorization and daemon mutation/inspection lane with Box-control before enablement. Existing 1 MiB frame bound retained; reject oversize, review bounded large inventory alternative separately. Never silently fall back to isolated import.

Telemetry: import_io completed_full_imports=1, actual streamed regular-file read/write/hash bytes and copy elapsed; integration copied bytes, Info reads/generated writes, removed regular bytes, elapsed wall time (includes interruption downtime), completed logical path barriers (not syscall attempts). Metadata writes and extra Info I/O separate, no physical device-counter claim. Failed incomplete imports not counted as successful. Eight-package storage fixture not native XCB acceptance. Actual cgroup counters, native protected job/cleanup, publisher/reclamation PR41/42/43/44 and independent joint review remain required. No live Fonts changes or repin.


## Privileged finite execution successor (supersedes initial proposals above)

Source baseline remains 4d1e3c0e, existing isolated register/import/release unchanged.
Actual adapter shared_execution.SharedExecution and SharedFiniteBackend use
the ordinary finite prepare/start/observe/cleanup/cancel path, never ordinary
register or release. Daemon constructor explicitly receives the candidate
adapter and uses its exact ordinary backend (same manager and barrier);
default main does not configure it, CAPABILITY_COMPLETE=False. Tests may
enable both gates only inside the explicitly disposable exact-pair fixture.
Systemd >=250, existing <254 literal-dollar ExecStart handling unchanged;
actual hosted systemd259 evidence is NOT systemd252 native acceptance.

Owner creates one protected root:root 0600 per-root grant under independently
chosen private approvals directory: sha256(canonical Project path)-<root_id>.json.
Exact fields schema=zog-shared-execution-selection-v1, project, peer=[uid,gid],
selection=full canonical open request, project_backing, state_backing,
generation_inode=[dev,ino]. Backing identity is inode, mount_id, major_minor,
root, source, fstype, boot_id. Independently select actual Project/state and
generation inode and manifest identity; never authorize by caller metadata
alone. No self-issued grants or automatic reapproval on reboot. Actual
Project and separately mounted STATE identities rechecked; nested input
mounts and different same-device mount instance refused. Independent
administrator must exclude legacy daemon, other direct PID1/SSM/root writers,
host mount aliases and competing producer writers before use; configured
daemon serializes mutation admission with protected approval directory flock
and ordinary-store, actual PID1 and cgroup checks. Ordinary read-only
inspection remains separate. Current conservative fence globally denies
other mutations while any shared root retained/unresolved. Native owner
must review impact on unrelated Project operations and select supported
layout; no deployment here.

Each job has protected original wire binding and ordinary execution record,
not an isolated registration. Before PID1 start, create two root-owned
anchor paths under approvals/workspace-anchors/<project SHA>/<root>/<job>/.
Durable intent before bind; descriptor-relative original workspace identity,
selected STATE mount and DAC checked; nonrecursive bind from held descriptor.
Pin actual anchor mount IDs and inodes, reject substitution; PID1 and daemon
must share mount namespace. BindPaths target original guest source/output
locations using protected anchor host paths. Live child root and guest
workspace inode readback checked, root immutable and systemd ProtectSystem,
PrivateNetwork, numeric peer identity, capabilities, limits and legacy
argv inherited. Anchors remain until actual terminal and process/unit/slice/
cgroup absence, normal unmount (never lazy), verify no mounts and remove
empty dirs. Cleanup journal allows exact retry. Unexpected state or missing
terminal evidence HOLD. Unknown attempted start never replayed. Cancellation
with observed exact InvocationID tested; null invocation allowed only on
known prepared not-started record, never blind cancellation of an attempted
start. Box pre-start cancellation and interrupted-open abandonment workflow
need joint review; no auto-retirement or fabricated successful result.
Existing journal barrier path preserved; hosted finite fixtures have
journal_status=not-enabled, require actual enabled broker/exit-hook proof
when selected by native owner.

**Exact wire aligned to Box-control c189a60ea0697feb1059b8b580b74de5503990a8:**
Lifecycle shared_compilation_{capabilities,call,status,root_status} with
operation,project_root,shared_contract=zog-shared-compilation-v1. Call/status
add request and request_id (full canonical logical SHA256); root_status adds
root_id. Receipts exact request_id,root_id,state,binding:{project_root,uid,gid}.
Capability withheld; eventual exact feature list lifecycle, finite-jobs,
authoritative-status, inventory-reference-v1, root-cleanup-proof-v1.
For >1MiB integrate only, replace output_inventory with inventory_ref =
{kind:"package-result-v1",rows_sha256,rows_count,rows_bytes} IN request.
No arbitrary reference path, extra full request file, or larger socket frame.
Derive exact approved attempt/packages/package/result.json; descriptor-safe
read bounded 128MiB, canonical rows <=64MiB, verify count/length/SHA256,
result identity and reconstructed full logical request ID before admission.
Result file retained through reference retry/status. Foreign/oversize/torn
reference HOLD. This supersedes earlier request_ref file proposal.

Finite shared_build_{prepare,start,observe,cleanup,cancel} fields:
operation,project_root,shared_contract,root_id,workspace_id,workspace_request,
job_id,request_id (ordinary controller-issued r1 token; server checks syntax
and SHA256(token)[:32] == job_id, exact retained token; token is NOT privilege).
workspace_id=workspace_request[:32]. Prepare/start add request (ordinary
finite fields, build_root_id=root_id, source/output workspace IDs =
workspace_id+"-source"/"-output"; no device_profile); cancel adds
expected_invocation_id. Prepare/start return ordinary record with original
shared request, shared_binding and token; observe actual systemd observation
plus shared_terminal/shared_io/last_live_io and cgroup_io =
{job_id,boot_id,invocation_id,io_stat} when measured. Cleaned historical
observe returns exists=false, terminal, io, last_live_io, final_slice_io.
Cleanup bool; cancel null. Actual successful terminal before cleanup and
all jobs for package success before integrate. Root status exact keys
root_id,state,binding,pending,prefix,import_io,integrations,footprint_absent,
jobs,cleanup_verified. Released/absent proof independently checks protected
footprint, anchor absence, retained jobs, ordinary store, PID1 Project
units and cgroups; no inference from missing local row; physical forget/
pruning remains separate reviewed transaction. Oversized response fails closed.

IOAccounting on actual shared service and dedicated retained slice. Capture
service live io.stat and manager counters; terminal service cgroup may
already be gone, so capture final dedicated slice subtree io.stat and
manager counters before cleanup stops/releases it, durably store with job,
boot and invocation. Null means unavailable, measured zero is zero.
Logical import and delta counts remain distinct from device accounting.
New sync_calls/sync_elapsed_seconds measure successful copy/staging file
and directory fsync; apply_sync_calls/apply_sync_elapsed_seconds persist
completed per-path barriers in cursor. Info generated/read/replaced bytes,
explicit inherited removed bytes separately. Interrupted syscall or pre-
cursor elapsed time may be unrecorded; metadata journal writes, kernel
flush/device effects and actual commands not included in logical bytes.
No additional full compiler content pass. Full metadata inventory and
ownership maps are still serialized at integration (metadata I/O, not
compiler content copy/hash/sync); further optimize metadata separately
if measurements warrant.

Hosted tests: actual daemon and PID1 two/eight package, root and nonroot
65534:65534, daemon death after actual delta rename with exact status/pending
retry, duplicate start refused, wrong-invocation cancellation refused,
known cancellation cleaned but no integration, original root and compiler
inode preserved, released cleanup proof. Real Box-control facade exact pin
with both gates test-only, separate large metadata codec and approved
same-device STATE mount substitution tests. Synthetic static executable
and tiny package output, not native XCB. Actual systemd252, target kernel
mount/cgroup/barrier behavior, independently attested owner grant/fence,
complete Image-build adapter and combined PR41/42/43/44/reclamation review
remain HOLD. No deployment or changes to current compiler/Fonts.
