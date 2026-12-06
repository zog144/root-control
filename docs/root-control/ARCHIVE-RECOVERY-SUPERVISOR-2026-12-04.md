# Restricted archive recovery supervisor — #18 candidate, native HOLD

Exact companion selections: host-install 31f06390389e0ab4e00e686ce9b56c990298f82f,
archive-mirror be7581dc767377117e442289b1e6b097bd2f41de, signer source from
root-control 363d0ce2f42c41589f8a42e2ee65902fa8527b7e.
No production activation; existing ACK history and signer pin v2 unchanged.
The supervisor tool is archive_recovery_supervisor.py. No generic sign RPC,
no new credential FD on recovery, no key creation.

The root-control trusted supervisor/Host owner must independently select
the exact process grant and whole canonical supervisor selection SHA256.
Fixed protected selection.json and selection.sha256 under
/etc/zog/archive-recovery (0600 each) are admission inputs, not data copied
from the application. They bind the actual boot, PID/starttime, invocation,
cgroup, executable and argv, original owner/state/signer/public-key pins,
current signed authority/policy, existing original receipt digest and
the original request/delivery digests. Original envelopes remain in
existing protected owner STATE files; the selection names those files
and does not persist another copy of delivery secret bytes. No new
authority/key generated here. Use exact original signed envelopes or HOLD.

Before key access: root-protected nofollow reads, actual /proc executable
and stable identity, independent manager selection for fixed
zog-archive-ack-recovery.service (systemd 252 cgroup-v2), exact unit digest
and actual MainPID/InvocationID/ControlGroup/FragmentPath/ExecStart and
role constraints. Manager readback is before seccomp; no fork/exec or
socket after hardening. Selected actual root process requires only
CAP_DAC_OVERRIDE, no supplementary nonroot groups, private mnt/net
namespace, loopback only, NoNewPrivs, core=0, isolated Python -I -S -B.
Nondumpable before reading sensitive envelopes. Deny fork/clone/exec,
ptrace/process_vm, namespace/mount and socket operations using libseccomp.
Trusted OS bootstrap/interpreter/libseccomp and manager remain TCB.
Runtime inventory is complete, read-only mount AND superblock (not just
a readonly bind of writable storage), no nested mount or symlink,
no site hooks or bytecode in selected import roots; check exact reviewed
critical companion blob plus approved SHA256 before imports, loaded module
origins and mapped files. Recheck protected selection, authority, policy,
process/role/runtime files and selected STATE backing at guarded boundaries.
Signer verifies held key-derived public identity before reservation/signing;
never return raw key or delivery bytes. Same-process fixed installer
run_selected, no unsigned caller callback, same owner/app/signer lock order.

The candidate manager contract requires ProtectSystem=strict and only
selected STATE as ReadWritePaths. That is a proposed restricted role layout,
not an installed unit or proof of a supported nonresident STATE layout.
Per-directory writable binds would violate current same-mount custody.
For a root-directory STATE, a writable exception may turn it into a
separate mount and fail the existing backend predicate. Jointly review
the actual mount arrangement; do not recast backend or pin to bypass.
A dedicated approved STATE volume with no unrelated writable state is the
initial candidate; independent durable volume/filesystem identity,
anti-rollback across boots, boot-specific mount observation and a complete
owner/authority/manager/mount writer fence remain external requirements.

OriginalChannel/Peer binds the existing original connected AF_UNIX
SOCK_SEQPACKET inode to kernel SO_PEERCRED and a retained pidfd, actual
PID/starttime/cgroup/invocation/executable hash and commandline. Bound
installer original-channel guard runs before/after existing socket checks,
no reconnect/replay. A connection's SO_PEERCRED does NOT authenticate
every subsequent message sender if an fd is inherited or passed. The root-control CredentialSocket adapter now enables SO_PASSCRED before
original dispatch, requires exactly one matching kernel SCM_CREDENTIALS
on the receipt packet, rejects/truncates unexpected ancillary including
SCM_RIGHTS and closes received rights, then strips only verified credentials
for the existing installer no-ancillary frame parser. This does not change
application payload bytes or authorize redelivery. Native owner must still
independently verify actual app runtime/unit and fence peer role changes.
A postpublication peer failure is uncertain, never a retry authority.
Existing app frame hook remains synthetic until integrated original writer.

Kernel tests exercise real peer PID substitution, socket substitution and
exit, file/backing substitution, seccomp and nondumpability, actual private
mount bind and writable-superblock refusal, and direct access denial for
another root role with a private masked key directory and zero capabilities
(including /proc/target/mem, fd, root and process_vm_readv). This is bounded
disposable evidence, not complete native isolation from every root role or
other privileged process root aliases. Ordinary root roles must receive a
masked key directory and no DAC/ptrace/mount bypass, protected private
PID/proc view excluding trusted Host root aliases, no writable shared
aliases or inherited descriptors; unrestricted administrator stays in TCB.
A separate actual private PID/proc + masked mount fixture verifies that an
ordinary capability-free root role cannot traverse the trusted Host root
through host PID proc aliases. The per-message test uses a forked sender
sharing the original socket and an unexpected FD; both must be refused.
Manager parser test uses simulated readback. No actual selected systemd
unit launch or full recovery through this supervisor yet. Existing
installer real signer/app/locks test uses synthetic supervisor facts.
Host-install must stage the exact installed runtime and generate the
independently authorized per-invocation grant via trusted manager launch
handshake, configure other role masks, integrate actual app receipt frame,
rerun full recovery through this supervisor, and test all alternative
root/proc alias and writer paths on a disposable Host. Work may prepare
offline interruption fixtures; native activation remains disabled.


## 2026-12-05 — real publisher pin alignment and two-process handoff

Successor selection for this supervisor ONLY: host-install
bc3c60b4c028ff6daa4022d1b9090eb8957bc86a (production source unchanged from 31f06390),
archive-mirror cec6d6de76f9f3256941db373cfe63e8daea4704, root-control
signer journal blob 4fd77bd0acd859e77fc7d94d7ed1fc5d0de75156. Keep earlier
historical source tests pinned separately. Replace provider_credentials
da0523e390ae381080ee72fac9e2d37362a0e09a with
3b8bedf844288ed6eca006b52b3f6ea3e14cc7b8 and add the real socket adapter
74c67cdd8059d1f4d7d13319585596fe626bcddf. The other nine critical blobs
match the selected sources. No fallback to old bytes, no digest-only
reapproval of a substituted publisher. New readonly tmpfs fixture stages
all eleven exact critical files, accepts exact SHA256 + Git blobs,
refuses rehashed prior publisher and altered adapter, incorrect SHA256,
and duplicate suffix. It does not attest a native immutable runtime.

Reviewed cec6d6de production changes from be7581dc: FD-only optional
callback threaded to _install_from_source; actual receive_verified_fd
constructs fixed callback, checks original receipt name/request/delivery/
revision/outcome and validate_receipt, socket dev/ino and SO_PEERCRED,
one bounded canonical send, no new FD. Called after receipt fsync/readback
and before pending retirement while original app lock held. Errors preserve
pending; no redelivery. The callback is internal trusted code, not a
caller-selected native plugin. Publication is not proof of accepted owner
receipt or signed acknowledgment. Review source/fixture scope only:
archive-mirror CI 47407182032 (code 0c13b52d, docs-only successor cec6d6de)
4 cases per version; host-install PR CI 47408709082 88 recovery + 8 separate
supervisor tests per successor job. Neither runs complete restricted
supervisor. Keep owner/app roles fenced: sender SO_PEERCRED alone does
not authenticate each inbound delivery packet on a transferred socket.
Use a dedicated original connection without descriptor inheritance/
transfer or alternate writers; the supervisor authenticates receipt
SCM_CREDENTIALS. Keep real app PID live until retain finishes (bounded
test rendezvous outside actual callback and after original app lock exit);
if peer exits or fails after publication, HOLD, no replay. A receipt
send return is not a durable owner acknowledgment.

Host-install two distinct recovery processes (disposable synthetic
credential only): first establish exactly one original delivery using
actual receive_verified_fd + root-control original_channel wrapper and
independent original peer selection, retain original pin outside app.
No synthetic frame callback or retrospective pin. Preserve existing
original signed envelopes, receipt, lock identities, public key and
journal and approved STATE backing. For each recovery, trusted manager
starts a fresh bounded process, pauses before reading selection at
reviewed bootstrap rendezvous, independently measures actual PID/start/
boot, cgroup, InvocationID, effective unit and actual namespace mount
identity, then atomically publishes protected selection/grant and its
digest outside app-controlled storage under exclusive writer fence.
The child must not mint its own approval. Grant expires within 900s,
binds actual process (including all capability fields, executable/
cmdline digests, namespace IDs, interfaces, NNP, seccomp/core, flags),
runtime SHA256 and unit SHA256, owner/state/signer pins, public key,
original request/delivery/policy/authority/receipt-pin/receipt hashes.
Use fixed systemd252 service, no drop-ins, exact ExecStart -I -S -B,
root:root only DAC_OVERRIDE, private mnt/net, loopback only, NNP, strict
ProtectSystem, only dedicated STATE writable, actual manager readback
before hardening. No unrelated fd >2. Ensure the independent grant
predicts/observes final post-hardening process facts; do not monkeypatch
_process or verify_manager and claim native proof. Resolve bootstrap
rendezvous and installed dependency loading before full run, including
Django configuration if needed by imports, actual OS stdlib/ELF loader/
libseccomp/extension paths and closed readonly import roots with no
pyc/pth/hooks, all loaded mappings in inventory. No writable aliases,
no bypass for root-directory STATE mount mismatch. Original request
and signed delivery remain 0600 owner-custodied files on approved STATE,
not duplicated in selection; exact authority and policy protected files.
Keep all writer fences across both runs; new grant per process, same
original pins, no resetting journal/high-water or extending old authority.
Use internal recover_selected only from reviewed disposable bootstrap;
LIVE_ACTIVATION remains false. Actual manager/role integration and
independently authenticated volume continuity still require review.

Return sanitized readback of distinct PID/starttime/invocation, exact
source/runtime digests, manager properties, held STATE and lock identities,
signer/owner high-water and accepted_count 0->1->2, signed seq [1,2],
distinct nonces, same receipt/delivery/request, one original writer/send,
unchanged installed ledger after retry, no pending or retired events.
Missing original receipt/pin HOLD before signer reserve, preserve exact
pending inode/bytes and owner observation journal, zero new observations
and no FD. Repeat substituted source with recalculated inventory, wrong
process/backing and app/sender key access refusals. No real credentials
or production activation, no historical pin migration.

## 2026-12-05 — owner-observed namespace binding for the recovery role

The restricted process cannot rely on reading `/proc/1/ns/mnt` or
`/proc/1/ns/net`: the existing capability set can correctly deny those reads.
The selected host-install role now requires
`zog-archive-ack-recovery-role-v2`. Its existing independently approved grant
must include a `namespaces` object with exactly `host_mnt`, `host_net`,
`selected_mnt` and `selected_net`. These are canonical kernel namespace
identifiers (`mnt:[123]` or `net:[456]`, with positive decimal identifiers),
measured by the trusted launching owner for PID 1 and the selected process
during the existing per-invocation rendezvous, bound to the same boot, PID,
start time and systemd InvocationID. The whole grant digest covers
these observations together with the exact process identity, expiry, runtime
and original owner/state/signer/receipt selections.

The child reads only its own mount and network namespace identifiers. The
role requires these to equal the selected identifiers and to differ from
the corresponding owner-observed host identifiers. Its full current process
readback must still equal `grant.process`; that process record retains
`mount_ns` and `network_ns`, and no longer includes the child-derived
`private_mount` and `private_network` booleans. This comparison is repeated
at the existing role checks. It neither accepts caller-selected namespace
facts nor obtains additional capabilities to inspect PID 1.

The supervisor outer selection remains `zog-archive-recovery-supervisor-v1`;
it passes the nested role grant unchanged to the exact selected role.
Old v1 role grants and missing, malformed or mismatched namespace observations
are refused. Prepare a fresh v2 grant for a fresh selected invocation through
the existing trusted owner; preserve the original delivery, receipt, journals,
keys and custody pins. Historical records are not rewritten or automatically
upgraded. The manager admission-only fixture's separate grant format is not
a substitute for this complete recovery-role grant.

This is source compatibility work for the observed PID 1 permission failure.
The existing account, capability, systemd, runtime and storage requirements
remain in force. Production dispatch remains disabled; complete two-process
recovery through the restricted supervisor and the outstanding native checks
above still require their own evidence.

The namespace-only supervisor selection used role Git blob
`e98e7c3e61590b2b2e0023e219e2b9a0f6641908` (SHA256
`db5de6f9083bcc2841511b609d877718e8a168c9eb803d0d8dc34311fac76789`).
The other ten critical companion blobs are unchanged. The exact-companion
fixture also rejects altered role bytes with an independently recomputed
runtime inventory, in addition to its publisher and adapter substitutions.

## Runtime verification with shared directory traversal

The selected role now traverses shared runtime directories once per complete
verification, holding and revalidating a bounded ancestor-descriptor chain.
It still reads and hashes every selected file at every existing guard; no hash
or successful verification survives a sweep. Deep paths and descriptor pressure
fall back to the original per-file verifier. Root-control selects role Git blob
`70df72353edf195d326ae381bceeef5bf1a8d0b6` (SHA256
`aaf0b5bebf5adbc53a577f121d9fdbde56703593c997fcd0b5473c09c78d1bc9`).
The other ten companion selections and all supervisor callbacks are unchanged.
See the host-install maintained `docs/archive-recovery-runtime-verification.md`
contract for traversal and tests.

## Selected Django application initialization

The archive provider imports its existing Django models through `store.py`.
Configuring settings alone does not initialize the application registry, while
calling `django.setup()` before `recover_selected()` imports Zog before runtime
admission and is refused. The supervisor therefore initializes Django after
checking the runtime and exact companions and selecting the approved import
roots, immediately before importing the recovery/application modules.

The trusted bootstrap selects a fixed `DJANGO_SETTINGS_MODULE` whose source and
dependencies are part of the immutable approved runtime. It must not initialize
the archive application before admission. The disposable integration settings
register the archive application without opening a database or running migrations.
This uses the application's existing Django dependency; it adds no service,
account, capability or storage requirement. The complete loaded module and
mapping checks still run after imports and at the existing recovery boundaries.

For the hosted fixture, the copied interpreter and ELF loader are selected from
the runner's existing OS runtime, with their standard library, selected source,
installed dependencies and shared-library closure in the existing readonly
runtime mount. The copied loader is the actual `/proc/self/exe`; the interpreter
binary is also included in the runtime inventory. Explicit loader search paths
and `LC_ALL=C`, `LANG=C` keep runtime mappings in that selected tree. This is
disposable integration evidence, not persistent-volume or production activation
acceptance. Source trees used for development remain writable.

The selected authority public key remains a hex string in the canonical JSON
selection. After admission, the supervisor converts its decoded bytes into the
existing `Ed25519PublicKey` type required by host-identify's signed authorization
verifier. Passing bare bytes would fail at public-key fingerprint verification.
This conversion retains the selected key and existing signature checks; it
changes no grant, envelope, receipt or wire schema and creates no key material.
