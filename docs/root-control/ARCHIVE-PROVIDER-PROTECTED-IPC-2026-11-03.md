# Root-control archive provider protected IPC source handoff · 2026-11-03

**No live activation.** This branch is a separately reviewed root-control **interface handoff**, not an implemented receiver or process. Its exact host-install companion source is `cdbee7e5e9b572e55447f46da75acc9b4b66dc61` (draft PR #23), archive-mirror `aba2fd4986ccbe4b4a7bd943f2d957083d6af0c9`, and host-identify `59dbc181f54c6ac29ee5eb1f83b6f322fb73c037`.

`project/archive-provider-ipc-source-handoff-v1.json` retains `archive_app_uid=null`, `archive_app_gid=null`, `authentic_native_witness=null`, `native_accepted=false` and `activation_allowed=false`. The source tests reject filling those fields with guessed values or selecting an issuer/Cloudflare profile. This is a source gate, **not** a reversible production feature flag.

## Intended native owner boundary

1. Root-control must independently validate and pin the original Host identity, installed rootfs, installation, protected STATE mount, application UID/GID, archive scope and exact Credential Authority public key. It must not inherit station-access, Cloudflare issuer or host-discover keyring authority.
2. A future dedicated root-control command connects to the selected archive-mirror application process over an authenticated AF_UNIX SOCK_SEQPACKET socket whose peer PID/UID/GID are verified using SO_PEERCRED and matched to independently provisioned service identity. A socket pathname alone is not identity. The dedicated socket identity must never alias `/run/zog/root-control.sock` or an issuer broker socket.
3. After an authenticated, current signed archive-specific grant and one-time nonce/delivery are committed, the receiving owner must durably claim `installing` **before** transmitting exactly one sealed anonymous credential FD with SCM_RIGHTS. No secret in argv, environment, JSON, journal or receipt. Both sides must dispose of unexpected/extra FDs on denial. The source-test host-install module checks only Unix peer/FD predicates; **root-control does not yet implement this transfer**.
4. The selected nonroot archive application, not the root caller, owns its protected 0700 private state and 0600 credential installation. The selected archive-mirror `provider_fd_adapter.receive_verified_fd` is the app-owned FD adapter, returning installed-unattested only; root-control must not write app credential bytes. No future system should import the synthetic in-process bridge as the IPC adapter.
5. On crash, missing acknowledgement or mismatch, **no redelivery**. Recover from current signed authorization and protected application-owned inspect + installed-byte attestation. A receipt must bind Host/installation/STATE/collection/credential/authorization/UID/GID/request/delivery to an independently authenticated application response and root-control ledger. Native verification must assess actual byte equality, provenance and storage durability; it cannot accept a caller-selected `witness_valid=True`.
6. Root-control commits signed revocation into common deny first, then invokes the archive process's separately signed application tombstone operation (no FD). If the application response is lost, only identical revocation reconciliation is permitted. Archive catalogue, retained objects, downloads and pins must remain untouched.

The current CI verifies immutable source pins, the disabled contract and host-install's peer/FD/checkpoint API shapes, with extensive negative cases for unauthorized UID/GID selection, wrong consumer purpose, activation and invented native witnesses. No service unit, protected socket, application-process harness, real key, STATE or credential transfer has been created.

**Disposition:** source contract ready for native implementation design; actual IPC implementation, operator authorization, protected installation and reboot acceptance remain NO-GO under archive-mirror issue #2.


## Task #59 — selected transport and independent witness source, 2026-11-29

The three exact selected source components agree on AF_UNIX SOCK_SEQPACKET, the canonical  `zog-archive-provider-fd-handoff-v1` field set, kernel peer authentication and exactly one sealed FD. The source contract and both CI workflows now select the merged PR #3 archive adapter and the PR #23 sender. STREAM is explicitly rejected. No listener or native activation is added.

The separately callable source-only `tools/archive_provider_native_attester.py` is not a service or a generic signing endpoint. It checks the actual selected app-owned 0700 directory and private 0600 single-link files using descriptor-relative no-follow opens; compares the full installed record against the verified current authority, selected scope and original operation; derives the byte reference from the independently verified signed delivery (never app-supplied bytes); refuses pending/revoked or inconsistent state and synchronizes/rechecks the actual files and directory. Revocation observes the current signed deny in the owner ledger and matches the app tombstone to that authorization, reads no secret, and preserves the original request/delivery identity. Both produce a v1 Ed25519 signed observation using a separately held private key only if its raw public-key SHA256 matches the independent selected pin. Tests use synthetic keys, synthetic ledger/delivery objects and actual local fixture files, not a native root/app boundary. No key is generated for production or selected by this branch.

**Native integration still HOLD:** host-install and root-control must establish a protected attester supervisor, actual independently verified scope/authorization/delivery and original ledger custody (including recoverable signed delivery reference and original verification timestamp; the existing owner ledger is secret-free and does not itself retain the original signed envelope), existing owner and app named locks throughout readback and signature, actual process/socket/starttime/cgroup/STATE/backing identity, and durable attester nonce and sequence high-water. Provision an archive-specific Ed25519 key through an independent protected owner; never store the private key in git, the sender, or app. Publish only key ID, raw public key and independently approved fingerprint in protected approval and native handoff. Key must be independently pinned before signature acceptance. Source helpers trust these supervisor inputs; they do not themselves establish their native provenance or allocate durable sequence. No key pin, native supervisor, signed receipt integration or installable native tuple supplied yet.

**Host-install verifier correction required:** `verify_native_signed_ack` in PR #23 omits direct comparisons of ACK host_id, registry_id and credential_revision to selected policy; add these checks. It also requires original transfer boot/InvocationID and authority/credential revisions to match the current policy even for revoked observations and reboot recovery. Preserve original transfer verbatim, independently validate historical tuple and original ledger binding, and verify current observation against separately selected current process and signed authority. A new authority revision is not a new delivery. A signed revoke after deny and tombstone must not require fabricating or replaying a delivery. Review whether v1 suffices or a versioned extension is necessary; no native use until the verifier can accept genuine observations and reject wrong destination/replay. No invented native witness, no redelivery, no live credential. Work #18 remains blocked on native installation and independent signer provisioning/approval; source CI cannot authorize this.


## Task #59 — historical installation under a newer approved authority

The source successor selects host-install PR #23 exact
61357a5dac8467516a4acf1a55a52566b80fc292. An installed observation checks the
current verified approval's full stable binding, credential and authorization
identity, the current owner ledger and current policy revision. The current
authority revision may advance, but only for the same credential revision and
without a rotation requirement. The original transfer and original verified
delivery remain bound to the original historical ledger row. Readback compares
the installed metadata to that original revision, not the current revision.
Only the ACK carries the current observation policy. No file or historical
record is rewritten, no second FD is sent, and the source activation flag
remains false.

Source tests include exact selected host-install verifier interoperation for
restart, revocation and newer approval (synthetic original envelope references
and ephemeral signing key), plus negative tests for retagged history, stale
ledger, changed credential, rollback, rotation, wrong binding and wrong bytes.
Independent archive-mirror review of the actual pair remains required. Original
envelope custody, original verification provenance, independent signer pin,
guarded current authority, actual application and process custody, and durable
challenge/sequence high-water remain native HOLD. This is not a native signer
or receipt-promotion authorization.


## #18 — independent signer sequence recovery, Stage 0 source only

Receiving-owner source selection host-install a1161f9e7cdaf1af0a4aca1556a7118895fb500c
(scoped root-control review 6141201862). The accepted #59 historical
observation pair remains unchanged; this adds a separate offline helper.
Exact lock order: owner directory flock, existing owner lock, original
application lock, independent signer lock. Never reacquire earlier locks
from the signer/witness/authority/terminal callback. No external network.
The native adapter must tie the actual held owner/marker/ledger and app
storage FDs to the selected mounted STATE and lock identities; the
installer's current ancestry guard alone is not proof of all those FDs.

SignerJournal in tools/archive_provider_signer_journal.py uses a dedicated
root-owned 0700 directory and preexisting 0600 single-link signer.lock,
selected by an independently approved canonical pin containing schema,
directory, root and lock [dev,ino], attester public-key SHA256 and original
transfer digest. Unique independent archive-only key and journal for a
fresh isolated binding, no legacy migration; never reuse this key with
another journal. Custody callback must prove persistent backing, original
pin and key selection, including cross-reboot anti-rollback requirements.
Never initialize from a missing prior journal. Explicit fresh unused-key
proof is mandatory.

Under that final lock, bind challenge to current policy, authority, owner
ledger and original transfer. Independently verify live pending challenge
and earlier nonce closure under the held owner/app locks; native callbacks
must use real guarded descriptor/evidence, not fixture booleans. Allocate
max(previous reserved sequence+1, receiver minimum), atomically publish
and fsync reservation before invoking existing independent witness. Verify
exact returned ACK payload and Ed25519 signature under the approved key.
Publish signed event atomically and fsync before returning; inspect never
returns a signature as a replay/promotion token. Reservation loss burns a
sequence. Same nonce is never signed again; the receiver retires uncertain
pending challenge and requests fresh nonce only after inspecting retained
state. Retain history, bounded 32, no trimming, no reset or redelivery.

Interrupted visible publication: re-sync directory before reporting or
selecting sequence. Complete pending pre-rename candidate can be recovered
only when it is exactly one reservation append or one previously reserved
signature completion and an independent callback verifies the transition
and owner context. Fsync candidate, recheck current/candidate and custody,
rename and fsync parent; no signature output. Incomplete/foreign/initial
pending state HOLD, preserve evidence. Actual fork exits and separate lock
contention tested in dedicated root fixture, plus exact receiving-owner
combined observe integration; ephemeral key and synthetic backing only.

Terminal receipt/application publication remains separate and HOLD: fresh
guarded original evidence plus exact terminal receipt identity/bytes,
same owner/app lock scope and durable intent, never nested record_receipt
or old ACK as a promotion token. Host-install owns owner ledger commit
adapter; archive-mirror owns supported app pending/secret/metadata/tombstone
reconciliation. Reestablish actual named file/directory barriers and
validate exact visible terminal row on lost acknowledgement, or HOLD if
ambiguity. Native mount-substitution, runtime/process/loader, independent
signer custody, owner authority and interrupted terminal/app publication
still require combined independent acceptance. No native start or secret FD.


## 2026-12-02 — signer held-descriptor and selected backing correction (#18)

Independent review 6153917881 accepted the nonce/sequence protocol but
required actual synchronized descriptor retention and independently
approved STATE/key backing. The successor does not change signed ACK fields,
reservation, prior-nonce closure, sequence burn, or no-redelivery policy.

The signer pin now uses zog-archive-signer-pin-v2, exact fields:
schema, directory, root [dev,ino], lock [dev,ino], key [dev,ino],
state (canonical absolute selected STATE root), state_identity [dev,ino],
backend (root-directory or partition), attester_sha256 (raw public key
digest), original_transfer_sha256. Independently approve the canonical pin
digest. Directory is a strict descendant of STATE. This file-backed
candidate selects preexisting private root-owned signer-key.raw (32-byte
Ed25519 seed, 0600, single link) in the same protected 0700 signer directory.
The corresponding independently approved public key must equal the public
key derived from the actual held key fd. No production key created or
written by these helpers; no key bytes in receipts, logs, or Git. A different
key storage provider needs a separately reviewed binding.

verify_custody now receives keyword descriptors state_fd, directory_fd,
lock_fd, key_fd, member_fd and member_name (latter pair optional). It must
verify the ACTUAL held descriptors against independently approved persistent
installation/STATE/backing and exclusive key custody, including across-boot
anti-rollback, not just reopen matching paths. The trusted witness adapter
must use the approved held key fd, not an independently selected key file.
The code also independently requires named inode and mount-ID agreement,
selected root-directory vs partition relation, no foreign nested signer
mount, protected DAC, exact key public identity, and matching actual journal
and temporary members. Old zero-argument callbacks and old v1 pins are not
accepted. Do not relabel or reset a prior journal. No existing native
signer migration is authorized; review separate continuity evidence if
there is a preexisting v1 journal. New source tests use ephemeral keys.

Normal publication creates one O_RDWR private temp, compares its exact
canonical bytes, fsyncs the same fd, checks name/mount and prior state,
keeps that descriptor open through rename, checks the new name, fsyncs
parent and rechecks exact bytes on that same descriptor. Pre-rename
recovery likewise opens the candidate once, verifies the exact permitted
transition and owner context, fsyncs and publishes the same descriptor;
no reopen of a potentially byte-equivalent substituted inode as evidence.
Unexpected pending or incomplete state HOLD. Inspect/reserve sync the
actual retained journal file before parent barrier. Keep original owner
directory -> owner lock -> application lock -> signer lock order.

Source tests cover two equivalent-byte temporary substitution faults
(normal and recovery), exact synchronized fd through rename, approved
key/backing refusal, five actual same-device private bind negatives
(key, lock, current journal, pending journal, directory), plus original
signer interruption/nonce tests and exact host-install 74560c64 combined
observe_signer adapter. Source fixtures do not establish real key/backing
provenance or a native writer fence.

Host-install 74560c6451e885399c03afdc2524a00f56cb286e scoped independent
ACCEPT (review 6157222348): actual held owner/app descriptor admission,
fresh signed observation and original receipt/terminal intent/ledger
publication under original lock scope. CI 46916471096: 40+23+5 per
Python version; separate 46916471074: 37 each. Those runs pin previous
signer 798eb89a. Host-install must adapt new v2 pin/key/actual-descriptor
observer and rerun actual combined terminal publication tests. Archive-mirror
owns application-side original pending/secret/metadata/tombstone/receipt
reconciliation; use the held original app directory fd, verify every actual
member, preserve original IDs/bytes, no nested lock or second install/FD.
Joint independent review, authenticated live backing/authority/process/loader
and native signer custody remain HOLD. No production activation.
