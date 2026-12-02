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


## #54/#55 — explicit verifier v2 and committed migration supervisor

Selected host-install #54 ddd17508c47fa69e03d6a7a5c17e748a170c81e3,
verifier Git blob a93ee349d10a7028bc9c34a4f76479e1e1864d65. The seven-field
outer approval remains unchanged: independently approved manifest SHA selects
capsule v1 or v2. The pinned verifier runs in trusted OS Python before target
import. The launcher requires exactly the corresponding report fields,
manifest SHA, canonical inventory SHA, interpreter SHA, wheel/member counts,
startup flags and import paths, and all four execution/activation claims false.
V2 additionally requires policy zog.receiver-wheel.data-relocation.jmespath-1.1.0.v1,
receipt SHA 01abf9e9873652e98b4a046d6954cccf37415103d5c96a840f1275d52d1d47ad,
and integer noninstalled_member_count=1; v1 rejects relocation fields.
Unknown/mismatched reports HOLD. This verifier remains for the original
7cea0733 receiver, not the successor; release-build authenticates the entire
25-wheel artifact and independently resolved/build-record-backed successor
closure, with a separately reviewed verifier pin when source changes.
Diagnostic source acceptance is not actual production capsule approval.

Reviewed host-install #60 bf046beb2060d2dcdc88170f119172f3c9d0c7bf.
Migration's exact plan, same-device original inode renames, precommit rollback,
lock order and immutable epoch design are accepted in principle. Independent
review requests a durability correction: reestablish parent directory fsync
on resumed existing destination directory publication before committed epoch,
and reject rollback-intent even with a committed epoch. See review 6119468998.
The native migration selection remains HOLD.

New host-side supervisor pre-dispatch gate (source only, not a dispatch
entrypoint) proposes a protected independently issued canonical JSON binding:
 /etc/zog/receiver-runtime/migrations/K.json, root:root 0600, with exact
fields schema=zog-issuer-receiver-migration-binding-v1, plan (exact canonical
installer plan object), plan_sha256 (independently approved plan digest),
journal_identity (dev, ino, uid, gid, mode). Proposed fixed retained journal
path /state/host-install/issuer-record-migrations/K, root:root 0700, outside
live receiver views; host-install must confirm the actual same-device durable
backing and path or review a different versioned binding. No user-controlled
journal path. For a non-resident Host, this path must be proved persistent
on the selected backing, not assumed. The binding is owner authorization
evidence, not a receiver-generated assertion or a launch grant.

verify_committed_migration compares the exact protected binding and installer
intent.json/epoch.json/destinations.json against the approved plan and live
authority/journal, destination and original provision/receiver/Project lock
identities. Refuses missing/uncommitted/rollback/conflicting legacy record
domain, replaced locks or different Host/install/STATE/Project. It does not
rerun the historical migration or freeze old mutable receipt/ledger bytes
after legitimate successor operations. Current record validation remains
the receiver's responsibility. The public apply_writable_mounts wrapper
reads the selected protected operation/runtime approval and calls the epoch
gate before and after the actual low-level overlays. Runtime-check still
does not mount operation data. The private mount primitive is tested
independently; production must never call it as an admission bypass.

authority_writer_guard acquires original migrated provision locks for a
trusted independently selected COMPLETE affected Project set, sorted and
nonblocking, rechecks the committed migration before/after guarded local
authority publication. Do not acquire receiver/Project locks or perform
network calls inside this writer guard. Existing root-control projection
publication already uses Project/provision locks; external shared authority,
policy, grant and revocation publishers must adopt the same inode protocol
and coordinated complete set before native activation. This helper does not
install a publisher or prove all external writers participate; persistent
native fence and independently selected owner/admission remain mandatory.

Dedicated CI pins both host-install revisions and original receiver checkout,
uses actual pinned upstream jmespath with synthetic remaining wheels, invokes
the pinned verifier through the launcher for both report schemas, consumes
host-install's real disposable same-inode migration fixture, exercises
pre/post gate and wrong-epoch/legacy/lock/binding refusals, signed replacement
and revocation under original provision-lock contention, and separately
runs the existing receiver and kernel private bind tests. This is source
and disposable evidence only, not actual native issuer migration, signer,
live publisher installation, real verity runtime or production execution.
Activation flags remain false.

## 2026-12-01 — normalized distribution metadata

Selected host-install e18977d5308fa380cbd8e96b512258bc4353201b,
verifier blob 9ae99cc759419b578d7c8563bb03af2f2638cca7. Single METADATA
Name is normalized with the existing canonical package name function;
duplicate and foreign names are refused. No changes to the report schema,
relocation receipt, independent outer approval or original receiver pins.
Host-install audited actual 25 archives separately; public CI 46713200382
passed 34 verifier and 56 original receiver tests per Python version,
optional private full capsule fixture skipped. This pin is diagnostic only;
new #55 first-party wheel bytes, native binary provenance, authenticated
signer, exact immutable runtime and operation dispatch remain HOLD.


## 2026-12-02 — #54/#55 separately pinned successor verifier

Host-install PR63 0f5a5d6b3f6b51adad3d5e7f0255419c713a5b94,
standalone verifier b70444e4cd5659254ae1d970be79b25a2a661ca9
(SHA256 a1d733a863456fe46e3091389c26352fccf53064767a96bf3a0cb0172a37d748).
Root-control independently matched all five critical files directly from
dc5838514ec4c35ebd6681ab593230e2e983eb3f to the verifier and release-build
c73ca506 measured source-to-wheel review. Exact host-install final CI
46951764553 passed 3 tests + 1 private ZIP skip per Python version; the
separate actual 25-wheel audit is host-install's evidence, not a repeated
root-control private artifact audit. Exact root wheel 1a03a880... remains
the packed dc583851 source. The outer launcher pin update changes only
tools/tests/workflow/docs, not packed receiver code.

The unchanged seven-field outer approval selects verifier SHA256 explicitly.
Historical verifier 6116807c... / 9ae99cc7 remains at its original fixed
path for original source only; successor SHA above selects separate trusted
/usr/libexec/zog/verify_issuer_receiver_successor_capsule.py. No fallback,
no automatic reinterpretation of an earlier approval. Both SHA256 and Git
blob are required. The successor exact verifier binds six source revisions,
25 original archives, descriptor/resolution digests, five critical files,
the retained exact jmespath relocation and closed v2 report. Launcher
independently checks the common report ABI and successor v2/source/counts
(25 wheels, 2907 installed files, one noninstalled member); all execution
and activation claims must be false. Historical verifier refuses successor
source, successor refuses v1 and predecessor. Dedicated tests check exact
source, verifier selection and refusal. No real native interpreter test.

Diagnostic manifest 5c68189924a7a16b7f25f2e692a3036d7c5c68205d630f6420ffa358b115194c
is NOT a native approval. Launch main rejects that manifest and any
rootfs file carrying either diagnostic sentinel or trap digest before
mount/target execution; offline pre-import verification remains possible.
The check is an additional refusal, not a substitute for authenticated
CPython 3.12.16/stdlib/loader/NSS/CA and four ELF provenance, closed
native manifest and verity/same-object proof, independently approved
offline signer, external runtime and operation approval. Release owner
must decide signing authority; no signer generated or approval issued.
Production dispatch stays disabled. Installer must stage the exact
successor verifier at the new trusted OS path only after joint selection.
