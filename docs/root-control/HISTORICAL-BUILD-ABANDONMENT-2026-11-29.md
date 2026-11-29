# Task #57 — offline abandonment of a completed legacy build with unknown outcome

The old box-control API already permits release after process cleanup without
requiring success: see box-control 644170fc441863307092f329bf7e23cb64eb33e2
BuildJobs.release_job/release_root and its missing-attempt cancellation tests;
root-control b655b0a2b2ba7abb5fddbdaadae01ef6e34bcb56 release/reclaim. But the old
client refuses root outside its home, and Work's Project owner cannot read the
retained root-owned record. The newer peer-bound v2 path intentionally refuses
legacy mutation. Do not change HOME, chown metadata, impersonate the peer, wrap
a legacy RPC as v2, or run the old daemon as a compatibility workaround.

This candidate is a separate trusted **offline administrator tool**, not a
normal daemon RPC or authorization to operate on the live Host. It uses the
same Project lock inode, selected-Project path checks from exact box-control
b5903779e72ea852a125a268dcd35189339dc4ae, existing root store layout and
durability primitives from root-control #55. Run only from an independently
attested maintenance interpreter/environment with these exact reviewed sources,
not the old Project interpreter, never replace or start the service just to
run this tool. Source tests mock native admission and systemd.

## Work approval and execution (after independent review/CI)

1. Original Host/installation/STATE and canonical Project, actual privileged
   store /var/lib/zog/build-resources, exact original job/request/resource,
   original boot and InvocationID, complete cleanup in BOTH records,
   completed/unknown/cancel_requested=true and no terminal exit code/signal.
   Confirm no other related job or uncertain recovery marker; no unverified
   output may become a successful build. R4 only, not R5 or Fonts #63.
2. Obtain explicit owner approval of abandonment (not success, not a replay):
   removal of the one private imported root and optional dedicated private
   null device, release of the one retained job/resource, preserve caller
   prepared root/source/output, records, journal and all other resources.
   No ownership/mode repair or reclamation of source/output directories.
   If actual legacy release needs such changes, separately review; this
   operation does not authorize them.
3. Quiesce and fence every controller/producer/dispatcher, service/socket
   activation and out-of-band writer for the entire maintenance window and
   until the terminal receipt. This is a trusted administrator prerequisite
   in addition to code checking the exact selected stopped service(s), no
   bound selected socket, original ProjectLock, absent exact service/slice,
   no matching queued systemd job and no populated matching cgroup.
   Do not run in a private mount namespace hiding actual Host mounts/cgroups.
   The tool is not an autonomous service-stop or freeze mechanism.
4. Independently inspect root:root 0600 single-link records (local job,
   local resource, privileged job and registration), exact SHA256 of each
   file, no additional associated job/sidecar, no unexpected mount under
   resource, original request/intent/units matching across controllers.
   Current tool intentionally refuses mixed record ownership, missing import
   while ready, arbitrary historical layouts or partially completed prior
   release. Return a precise HOLD instead of changing permissions or editing
   files. The original R4 readback alone does not establish these predicates.
5. Protected root owner provisions /etc/zog/build-abandonment/approval.json
   root:root 0600, protected root-owned non-group/world-writable ancestors.
   Exact JSON keys: schema=zog-historical-build-abandonment-approval-v1,
   operation=abandon-unknown-retain-records, project (canonical absolute),
   job_id, resource_id (32 lowercase hex), expected_sha256 (exact four keys
   job, resource, privileged_job, registration with 64 lowercase hex each),
   original_boot_id, original_invocation_id, authorization_reference (owner
   decision), host_machine_id (current /etc/machine-id), project_identity
   and store_identity (each device and inode from stat of canonical Project
   and its actual privileged Project area, not imported root), quiesced_units
   (actual selected service names), controller_sockets (default
   /run/zog/root-control.sock plus actual alternate historical endpoints).
   Do not fabricate or infer approvals; keep the approval and digests local.
   Work independently verifies Host fingerprint and STATE identity; machine-id
   and inode checks alone are not identity attestation.
6. Under the reviewed trusted maintenance runtime, invoke the installed
   tools/abandon_legacy_build.py with Python -I -B and no arguments, clean
   trusted startup environment. It persists a root-private sibling
   <resource-id>.abandonment.json intent before mutating either controller,
   binds the approval digest and preserves original records. It marks the
   local job resources_released=true without altering completed/unknown,
   transitions privileged registration ready -> releasing -> released,
   removes only the private import/device after no-mount checks, fsyncs the
   directory, marks local resource released, then durably completes receipt.
   Privileged job/journal/caller outputs remain unchanged. Retry with SAME
   approved record under same maintenance fence; recognized forward-only
   states resume; visible replacements are re-fsynced. Unrecognized pending
   temp, mismatched identity or ambiguous state is HOLD, not manual cleanup.
7. Return exact original and final IDs, record digests, terminal receipt,
   unknown outcome retained, imported root absent, both release states,
   no new start/registration or output acceptance, no other changed resource.
   Do not resume original R4. Image-build owner separately records producer
   abandonment through supported producer state transition if needed; this
   tool does not mark a pipeline successful or silently unlock producer state.
   Keep modern v2 legacy replay/pruning prohibitions; do not start an older
   retention worker that might prune these historical records.

No native command was run for this PR. Do not install or operate until
box-control independent source review, exact CI and owner abandonment approval
are available. Native maintenance fencing and actual record compatibility are
Work gates. No general legacy mutation or permission bypass is introduced.


## Independent review correction

The protected abandonment receipt now uses schema zog-historical-build-abandonment-v2.
It retains the four exact original file byte strings in bounded canonical base64,
revalidates every snapshot against the independently approved SHA256 on each retry,
and permits only those original bytes or the deterministic successor encoding of
the selected box-control replace_json implementation. The untouched privileged
job must remain byte-identical. Even semantically equivalent JSON rewrites HOLD.
The previous draft v1 receipt is not accepted or automatically converted; no live
operation was authorized at that revision.

While holding the existing ProjectLock, reject final and pending sibling names
of mutation-incomplete.json, session-recovery-pending.json, build-pruning.json
and retention-incomplete.json, plus unexpected local or privileged record
publication sidecars. Preserve all such evidence. Reject setgid replacement
parents that would change the resulting record group. Validate historical
request token shape, SHA256-derived job ID, runtime ID and original start
binding. Historical-format fixture tests use the real companion Project
validator and advisory lock; native systemd and custody remain Work gates.
The independent global maintenance fence must survive interrupted sessions
and reboot until terminal receipt and final readback; the tool's checks
do not themselves fence unlisted services, timers or external writers.
