# Task #55 — trusted receiver launcher, source candidate

This separate branch is stacked on root-control #16 exact 7cea07336aacee09449597ac208ba5207ed2e51f, without changing the accepted disposable receiver. Host-install #54 exact c9b341de8d3c5102dde76c3497786c57d8dae00c supplies the independent verifier and its existing capsule manifest format. The following seven-field runtime-check approval is now agreed as a source contract by host-install in PR #58 comment 7264078247; it is not a production-issued approval. The predecessor disposable receiver #16 remains unchanged on its separate branch.

## First executable stage: isolated runtime-check only

Trusted OS (independently installed and pinned Python, loader, stdlib, dmsetup, readelf and launcher source) invokes the fixed tool with -I -S -B, no additional arguments, no ambient LD/PYTHON or other startup config before the trusted interpreter starts. No generic RPC or service entry point. The candidate reads root-owned no-follow external approval/manifest and pins the exact host-install verifier source by Git blob plus SHA256. The agreed canonical JSON approval at /etc/zog/receiver-runtime/approval.json (0600 root:root) has exactly:
- schema: zog-issuer-receiver-launch-approval-v1
- operation: runtime-check (all other operations rejected)
- manifest_sha256: SHA256 of the existing canonical capsule manifest at /etc/zog/receiver-runtime/manifest.json
- verifier_sha256: SHA256 of independently installed /usr/libexec/zog/verify_issuer_receiver_capsule.py
- verity_root_hash: approved SHA256 root digest
- verity_table_sha256: SHA256 of exact trusted dmsetup table stdout (including newline; binds local device IDs and geometry)
- python_soabi: cpython-312-x86_64-linux-gnu

Producer stages exact capsule at /run/zog/receiver-runtime/capsule, a strict read-only dm-verity-backed ext4/squashfs/erofs mount (CRYPT-VERITY UUID, readonly block device, no ignore-corruption options). No writable aliases or nested mounts. The launcher makes its own private mount and network namespace, checks mount ID/device/readonly status/table/root hash/status, runs the pinned verifier on the same capsule, inspects actual manifest ELF files using independently trusted readelf (ELF64 x86_64, in-capsule interpreter, unambiguous basename DT_NEEDED, no RPATH/RUNPATH or loader overrides in this first restricted format). Rechecks mount identity and uses the retained rootfs directory descriptor to chroot; drops all caps, sets no-new-privileges, disables core dumps, closes inherited extra descriptors, executes fixed Python -I -S -B -c bootstrap with clean environment. The bootstrap checks actual startup paths, Python version/SOABI and imports SSL, hashlib, requests, cryptography and the selected disabled receiver from the selected root, rejects foreign module file paths. No host Project/STATE/credential mounts, no Host network or credentials. The check is not an operation grant.

## Remaining gates

This is partial source implementation, not an approved production launcher. The first strict ELF pass rejects nonstandard RPATH/relative library layouts rather than inventing a resolution; it does not independently prove every dlopen or glibc search resolution. Native runtime probe, actual mapped library identity (including NSS/OpenSSL providers), verity mutation and mount-race negatives, real approved wheel/build/ELF closure, and trusted OS launcher/verifier installation remain necessary. Host-install must provision the agreed outer approval, update/revocation serialization (trusted administrator/DM table mutation is outside private mount namespace), exact image geometry/backing mapping and bootstrap trust. Source tests mock native operations; no actual dm-verity mount/target execution claimed. Require separately reviewed operation/identity/admission contract, exact live readonly Project/authority/NSS mappings and the actual approved capsule before enabling receive/cancel/recover dispatch; do not pass a caller admission dict or private key in argv/env, and do not toggle LIVE_NETWORK_ACTIVATION. Preserve #47's independently authorized disposable test. Native acceptance and production activation HOLD.


## 2026-11-30 — selected operation, data paths and live authority

Owner decision: https://github.com/zog144/root-control/pull/58#issuecomment-7264078247 .
This successor intentionally changes the receiver/installer source on this
branch; do not confuse it with the unchanged #16 disposable acceptance tuple.
The agreed runtime-check seven fields remain unchanged.

Let A=/etc/zog/issuer-credentials, P=the exact canonical Project, K=SHA256
of the UTF-8 P string, and S=the verified storage ID. The successor has one
path epoch, no fallback:
- A/records/K/ root:root 0700; K.lock, K.pending.json, K.installed.json
  root:root 0600 single-link, same-directory atomic publication.
- A/https-receipts/K/ root:root 0700; K.credential-ledger.json,
  K.operation.json, K.operation.json.lock, same private file policy.
- P/state/box-control.lock is the existing controller lock inode. Open
  existing locks without O_CREAT or truncation, check regular single-link
  files, actual selected identity and named inode after acquisition and
  before exit. Same receiver -> Project -> provision ordering as applicable.
- P/state/mounts/persistent/S/certificate-data/dns is pre-provisioned
  U:G 0700 storage. No creation by receiver. Only the private credential
  target and same-directory atomic temporary file are published there.
  A legacy record domain or unresolved publication sidecar is HOLD.

Local FD installation, projection publication, require_installed, inspect
and HTTPS receive/cancel/recover use the new provision domain. Do not run
old or new consumers concurrently through different path epochs. Installer
owns offline migration of original lock/ledger inodes and backing custody.

The source operation-selection schema is proposed for installer review at
/etc/zog/receiver-runtime/operations/K.json (root:root 0600, live readonly
directory view). Canonical sorted compact ASCII JSON without newline, no
unknown/duplicate fields. Exact fields: schema=zog-issuer-receiver-operation-v1,
operation=receive/cancel/recover, operation_id, project, host_id,
installation_id, state_volume_id, host_fingerprint, grant_id, storage_id,
uid, gid, profile_sha256 (canonical complete selected profile+local binding),
authorization_sha256 (canonical independently verified current signed
authorization projection), runtime_approval_sha256 (exact outer approval
bytes), request_id (null for receive; exact existing UUID for cancel/recover),
identities (project, records, receipts, provision_lock, receiver_lock,
project_lock, dns; each dev, ino, uid, gid, mode as integer fields). UUID and
digest forms are enforced. No generic argv, module, path or admission grants.
Installer must independently provision these values, not derive authority
from the runtime or user caller; actual Host/STATE and backing mount proof,
protected local identity and activation remain separate. In source tests
only, fixture owner creates disposable selected operations.

issuer_receiver_scope.py reopens protected current operation/runtime
approval names and selected existing data inodes on each live check. The
receiver also rereads signed current authorization, local profile, pin,
owner authority, policy, projection, grant and original operation binding.
Check before write-ahead repair/claim/commit, after network return before
saving delivery, under Project/provision lock before credential intent and
publication and installed receipt, before sending terminal acknowledgement
and after its response before local acknowledgement. Drift denies further
side effects without rewriting unknown history or clearing pending/rotation
evidence. No lock is held across remote HTTPS. For check+commit atomicity
the native owner MUST serialize all affected local authority publishers and
revokers using the existing provision lock (shared authorities require
coordination across all affected Projects); this installer/owner writer
coordination is not supplied by the predicate itself. Station must also
independently verify current authority. A file-only bind of replaceable
authority is forbidden; dedicated live readonly directory views are needed.

The trusted launcher now contains apply_writable_mounts, an inode-bound
nonrecursive bind stage for use AFTER independent immutable runtime
verification and independently selected readonly live data views. Receive:
records/K, receipts/K, ProjectLock and DNS writable. Cancel/recover:
receipts/K and provision/Project lock files only, provision directory and
DNS readonly. Verify exact same source/target inode, no nested mounts,
private readonly pre-views, nosuid/nodev/noexec per writable mount, exact
final writable set. The stage rejects missing or changed paths and is
not called by the runtime-check entry point. On failure discard the private
namespace. The supervisor must use an independently pinned trusted OS copy
of the scope predicates; do not import candidate code before verification.
This is not the full credential dispatcher: provisioning independently
approved readonly live data views, launch/operation admission and native
identity injection, minimal capability proof, actual #54 real artifact
and end-to-end immutable target execution remain HOLD.

Implementation/test checkpoint e98a3a183f355e0186a4e276f58671bffd55849d:
exact box-control 73d64fb8b643e27667ac719080a37913c008b5dd and image-build
1f07e83dbd80dacb9bed0d6494c697375f0e26cd; pinned host-identify
4a176373ff4cb47a66a8ab1b5fd3d6ff01ff2a3b and host-install verifier above.
CI 46454300288 passed 86 source tests plus three actual private namespace
bind cases per Python 3.12/3.13; three mount tests skipped in ordinary source
step and executed in separate sudo step. Actual disposable bind tests show
write refusal in readonly provision/DNS views, shared lock inodes and
visibility of host-side atomic authority replacement. Synthetic signed
authority replacement/revocation during delivery and acknowledgement return
preserves uncertain/terminal-unacknowledged evidence without extra install.
Canonical interop 46454300272 passed 4+26 tests per version. These are
not real verity image, installed runtime, live Host, credential or migration
acceptance. LIVE_NETWORK_ACTIVATION and PRODUCTION_ACTIVATION remain false.
