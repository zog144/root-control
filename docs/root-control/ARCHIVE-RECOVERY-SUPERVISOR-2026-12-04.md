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
