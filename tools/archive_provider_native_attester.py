"""Independent archive app-owned storage witness primitives (source only).

Not a service or an authority to install, revoke, or redeliver credentials.
The trusted native supervisor must independently authenticate the original
delivery, current authority/deny ledger, process and STATE identity, and hold
the existing owner and application locks through observation and signature.
Never expose this module as a daemon RPC. Native key selection is not supplied
by the application or the root sender.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import stat
import uuid

LIVE_ACTIVATION = False
ACK_SCHEMA = "zog-archive-provider-native-ack-v1"
ACK_DOMAIN = b"zog-archive-provider-native-ack-v1\0"
INSTALL_SCHEMA = "zog-archive-provider-credential-installation-v2"
REVOCATION_SCHEMA = "zog-archive-provider-credential-revocation-v1"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
IDENTITY_FIELDS = ("host_id", "host_fingerprint", "installation_id",
                   "state_volume_id", "registry_id")
ACK_POLICY_FIELDS = ("host_id", "registry_id", "scope_id", "installation_id",
                     "state_volume_id", "boot_id", "invocation_id",
                     "credential_revision", "authority_revision",
                     "app_source_sha256")


class WitnessHold(ValueError):
    pass


def require(condition):
    if not condition:
        raise WitnessHold("independent archive witness unresolved")


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _identity(value):
    require(type(value) is str and HEX64.fullmatch(value))
    return value


def _uuid(value):
    try:
        require(type(value) is str and str(uuid.UUID(value)) == value)
    except (ValueError, TypeError, AttributeError):
        raise WitnessHold("invalid witness operation identity") from None


def _directory(fd, uid, gid):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) == (uid, gid)
            and stat.S_IMODE(info.st_mode) == 0o700)


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read(fd, name, uid, gid, limit):
    """Read and synchronize the actual selected inode, not an app response."""
    require("/" not in name and name not in (".", ".."))
    filefd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=fd)
    try:
        before = os.fstat(filefd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and (before.st_uid, before.st_gid) == (uid, gid)
                and stat.S_IMODE(before.st_mode) == 0o600
                and 0 < before.st_size <= limit)
        raw = os.pread(filefd, limit + 1, 0)
        require(len(raw) == before.st_size)
        os.fsync(filefd)
        require(_fingerprint(before) == _fingerprint(os.fstat(filefd))
                == _fingerprint(os.stat(name, dir_fd=fd, follow_symlinks=False)))
        return raw
    finally:
        os.close(filefd)


def _absent(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise WitnessHold("unresolved archive storage entry")


def _json(raw):
    def unique(items):
        result = {}
        for k, v in items:
            require(k not in result)
            result[k] = v
        return result
    result = json.loads(raw, object_pairs_hook=unique)
    require(type(result) is dict and _canonical(result) == raw)
    return result


def _check_scope(policy, selected):
    require(policy["consumer"] == selected["consumer"] == "archive-mirror"
            and policy["purpose"] == selected["purpose"] ==
            "archive-mirror-upstream-fetch"
            and all(policy[k] == selected[k] for k in
                    ("host_id", "registry_id", "scope_id", "installation_id",
                     "state_volume_id", "credential_revision"))
            and type(policy["app_uid"]) is int and policy["app_uid"] > 0
            and type(policy["app_gid"]) is int and policy["app_gid"] > 0)
    return _identity(selected["scope_id"])


def _installed_record(selected, authorization, delivery):
    return {"schema": INSTALL_SCHEMA,
            **{k: selected[k] for k in (*IDENTITY_FIELDS, "scope_id",
                "credential_id", "credential_revision", "provider_id",
                "provider_origin", "provider_role", "role_revision",
                "collections", "operations")},
            "authorization_id": authorization["authorization_id"],
            "authorization_revision": authorization["revision"],
            "delivery_id": delivery["delivery_id"]}


def _revoked_record(selected, authorization):
    return {"schema": REVOCATION_SCHEMA,
            **{k: selected[k] for k in (*IDENTITY_FIELDS, "scope_id",
                                        "credential_id")},
            "credential_revision": authorization["credential_revision"],
            "authorization_id": authorization["authorization_id"],
            "authorization_revision": authorization["revision"],
            "revoked_at": authorization["revoked_at"]}


def _owner_binding(ledger, selected, authorization):
    canonical = ledger["canonical"]
    require(all(canonical[k] == selected[k] for k in
                (*IDENTITY_FIELDS, "credential_id", "consumer", "purpose"))
            and canonical["authorization_id"] == authorization["authorization_id"]
            and canonical["authorization_revision"] == authorization["revision"]
            and canonical["credential_revision"] == authorization["credential_revision"]
            and canonical["authorization_status"] == authorization["status"])


def _original_row(ledger, transfer, selected):
    require(transfer["schema"] == "zog-archive-provider-fd-handoff-v1"
            and transfer["action"] == "deliver"
            and all(transfer[k] == selected[k] for k in
                    ("host_id", "registry_id", "scope_id", "installation_id",
                     "state_volume_id", "consumer", "purpose")))
    _uuid(transfer["request_id"])
    _uuid(transfer["delivery_id"])
    matches = [r for r in ledger["canonical"]["requests"]
               if r["request_id"] == transfer["request_id"]]
    require(len(matches) == 1 and matches[0]["delivery_id"] == transfer["delivery_id"]
            and matches[0]["credential_revision"] == transfer["credential_revision"]
            and matches[0]["authorization_revision"] == transfer["authority_revision"]
            and matches[0]["status"] in ("delivered", "installed"))
    return matches[0]


def _ack(policy, transfer, kind, nonce, sequence, signing_key, independent_pin):
    # The private key is held by a separate trusted attester, never by the
    # application or by a caller supplying its own public key. This primitive
    # checks an independently selected raw-public-key SHA256 pin.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    require(isinstance(signing_key, Ed25519PrivateKey))
    public = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    require(hmac.compare_digest(hashlib.sha256(public).hexdigest(),
                                _identity(independent_pin)))
    _uuid(nonce)
    require(type(sequence) is int and sequence >= 1)
    value = {"schema": ACK_SCHEMA, "kind": kind,
             **{k: policy[k] for k in ACK_POLICY_FIELDS},
             "request_id": transfer["request_id"],
             "delivery_id": transfer["delivery_id"],
             "sequence": sequence, "fresh_nonce": nonce,
             "witness": {"status": kind,
                         "installed_bytes_verified": kind == "installed"}}
    return {**value, "signature_ed25519": base64.b64encode(
        signing_key.sign(ACK_DOMAIN + _canonical(value))).decode("ascii")}


def attest_installed(directory_fd, *, policy, selected, original_transfer,
                     authorization, verified_delivery,
                     owner_ledger, nonce, sequence, signing_key, independent_pin):
    """Source witness for actual private bytes after an independently verified delivery.

    Native integration must obtain verified_delivery from the
    original signed delivery and retained verified owner custody, not from the
    app or the untrusted transfer. authorization is independently verified
    current authority, including the full stable credential binding. Its
    revision may advance only for the same credential; the original verified
    delivery/row must never be rewritten or reconstructed. selected is the
    canonical provider scope. owner_ledger
    is the actual guarded protected ledger, not a reconstructed dictionary.
    Sequence allocation and nonce persistence are separate native owner gates.
    """
    stem = _check_scope(policy, selected)
    _owner_binding(owner_ledger, selected, authorization)
    original_row = _original_row(owner_ledger, original_transfer, selected)
    original_revision = original_row["authorization_revision"]
    # The current signed approval can advance without installing another
    # credential. The historical verified delivery and app record stay bound
    # to the original request row, while the ACK binds the current policy.
    require(all(authorization.get(k) == selected[k] for k in
                (*IDENTITY_FIELDS, "credential_id", "consumer", "purpose"))
            and type(original_revision) is int and original_revision > 0
            and type(authorization["revision"]) is int
            and authorization["revision"] >= original_revision
            and type(authorization["credential_revision"]) is int
            and authorization["credential_revision"] ==
                original_row["credential_revision"] == selected["credential_revision"]
            and owner_ledger["canonical"].get("rotation_required", False) is False)
    require(authorization["status"] == "approved"
            and owner_ledger["phase"] in ("installing", "installed")
            and owner_ledger["revoked"] is False
            and owner_ledger["request_id"] == original_transfer["request_id"]
            and owner_ledger["delivery_id"] == original_transfer["delivery_id"]
            and verified_delivery["request_id"] == original_transfer["request_id"]
            and verified_delivery["delivery_id"] == original_transfer["delivery_id"]
            and verified_delivery["authorization_id"] == authorization["authorization_id"]
            and verified_delivery["authorization_revision"] == original_revision
            and verified_delivery["credential_revision"] == selected["credential_revision"]
            and policy["authority_revision"] == authorization["revision"]
            and verified_delivery["credential_id"] == selected["credential_id"]
            and verified_delivery["consumer"] == selected["consumer"]
            and verified_delivery["purpose"] == selected["purpose"]
            and verified_delivery["schema"] == "zog-credential-delivery-v1"
            and verified_delivery["secret_format"] == "base64")
    original_bytes = base64.b64decode(verified_delivery["secret"], validate=True)
    require(0 < len(original_bytes) <= 65536 and
            base64.b64encode(original_bytes).decode("ascii") == verified_delivery["secret"])
    uid, gid = policy["app_uid"], policy["app_gid"]
    _directory(directory_fd, uid, gid)
    for suffix in (".pending.json", ".revoked.json"):
        _absent(directory_fd, stem + suffix)
    record = _json(_read(directory_fd, stem + ".json", uid, gid, 16384))
    original_authority = {"authorization_id": verified_delivery["authorization_id"],
                          "revision": original_revision}
    expected = _installed_record(selected, original_authority, verified_delivery)
    require(type(record.get("installed_at")) is int and record["installed_at"] > 0
            and {k: v for k, v in record.items() if k != "installed_at"} == expected)
    actual = _read(directory_fd, stem + ".secret", uid, gid, 65536)
    require(hmac.compare_digest(actual, original_bytes))
    os.fsync(directory_fd)
    for suffix in (".pending.json", ".revoked.json"):
        _absent(directory_fd, stem + suffix)
    require(_json(_read(directory_fd, stem + ".json", uid, gid, 16384)) == record
            and hmac.compare_digest(_read(directory_fd, stem + ".secret", uid, gid,
                                          65536), original_bytes))
    return _ack(policy, original_transfer, "installed", nonce, sequence,
                signing_key, independent_pin)


def attest_revoked(directory_fd, *, policy, selected, original_transfer,
                   signed_revocation_verified, owner_ledger, nonce, sequence,
                   signing_key, independent_pin):
    """Source witness of a durable matching tombstone after common deny.

    signed_revocation_verified must be the verified canonical authorization
    object from the independent authority validator (never a boolean or app
    response). The historical original transfer remains unchanged. Current
    observation boot/InvocationID and authority revision come from policy.
    The caller must hold the original native guards and separately prove
    application denial. No credential FD, secret read, or archive deletion.
    """
    stem = _check_scope(policy, selected)
    authorization = signed_revocation_verified
    _owner_binding(owner_ledger, selected, authorization)
    _original_row(owner_ledger, original_transfer, selected)
    require(authorization["status"] == "revoked"
            and owner_ledger["phase"] == "revoked" and owner_ledger["revoked"] is True
            and policy["authority_revision"] == authorization["revision"]
            and authorization["revision"] > original_transfer["authority_revision"]
            and authorization["credential_revision"] >= original_transfer["credential_revision"])
    uid, gid = policy["app_uid"], policy["app_gid"]
    _directory(directory_fd, uid, gid)
    record = _json(_read(directory_fd, stem + ".revoked.json", uid, gid, 16384))
    require(record == _revoked_record(selected, authorization))
    os.fsync(directory_fd)
    require(_json(_read(directory_fd, stem + ".revoked.json", uid, gid, 16384)) == record)
    return _ack(policy, original_transfer, "revoked", nonce, sequence,
                signing_key, independent_pin)
