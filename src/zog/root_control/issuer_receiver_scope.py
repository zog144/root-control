"""Closed operation selection and narrow writable mount policy.

This module is pure stdlib so the trusted supervisor and selected receiver can
share its predicates. It does not grant native admission or activate networking.
The installer owns migration, the readonly live views and protected approval.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

SCHEMA = "zog-issuer-receiver-operation-v1"
AUTH_ROOT = Path("/etc/zog/issuer-credentials")
RUNTIME = Path("/etc/zog/receiver-runtime")
HEX = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[0-9a-f]{32}\Z")
KINDS = ("receive", "cancel", "recover")
IDENTITIES = ("project", "records", "receipts", "provision_lock",
              "receiver_lock", "project_lock", "dns")
_ACTIVE = ContextVar("issuer_receiver_operation", default=None)


class ScopeHold(ValueError):
    pass


def require(condition):
    if not condition:
        raise ScopeHold("selected issuer receiver operation unavailable")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out)
        out[k] = v
    return out


def _uuid(value):
    try:
        require(type(value) is str and str(uuid.UUID(value)) == value)
    except (TypeError, ValueError, AttributeError):
        raise ScopeHold("invalid receiver operation identity") from None


def parse(raw, runtime_raw):
    value = json.loads(raw, object_pairs_hook=_pairs)
    require(type(value) is dict and canonical(value) == raw and set(value) == {
        "schema", "operation", "operation_id", "project", "host_id",
        "installation_id", "state_volume_id", "host_fingerprint", "grant_id",
        "storage_id", "uid", "gid", "profile_sha256", "authorization_sha256",
        "runtime_approval_sha256", "request_id", "identities"})
    require(value["schema"] == SCHEMA and value["operation"] in KINDS)
    project = Path(value["project"])
    require(project.is_absolute() and project != Path("/")
            and str(project) == value["project"] and ".." not in project.parts
            # Prevent selecting an ancestor of the runtime or authority trees.
            and project.parts[1] not in ("usr", "lib", "lib64", "etc", "proc",
                                        "sys", "dev", "run", "bin", "sbin", "boot", "opt")
            and len(project.parts) >= 3
            and not project.is_relative_to(Path("/state/host-install"))
            and not project.is_relative_to(Path("/var/lib/zog"))
            and not project.is_relative_to(Path("/var/run")))
    for k in ("operation_id", "host_id", "installation_id", "state_volume_id"):
        _uuid(value[k])
    for k in ("grant_id", "storage_id"):
        require(type(value[k]) is str and ID.fullmatch(value[k]))
    for k in ("host_fingerprint", "profile_sha256", "authorization_sha256",
              "runtime_approval_sha256"):
        require(type(value[k]) is str and HEX.fullmatch(value[k]))
    require(digest(runtime_raw) == value["runtime_approval_sha256"])
    for k in ("uid", "gid"):
        require(type(value[k]) is int and 0 < value[k] < 2**31)
    if value["operation"] == "receive":
        require(value["request_id"] is None)
    else:
        _uuid(value["request_id"])
    require(type(value["identities"]) is dict and
            set(value["identities"]) == set(IDENTITIES))
    for info in value["identities"].values():
        require(type(info) is dict and set(info) == {"dev", "ino", "uid", "gid", "mode"}
                and all(type(n) is int and n >= 0 for n in info.values())
                and info["ino"] > 0 and info["mode"] <= 0o7777)
    return value


def paths(value, *, authority_root=None):
    authority_root = AUTH_ROOT if authority_root is None else authority_root
    p = Path(value["project"])
    k = digest(str(p).encode())
    records = authority_root / "records" / k
    receipts = authority_root / "https-receipts" / k
    return {"project": p, "records": records, "receipts": receipts,
            "provision_lock": records / (k + ".lock"),
            "receiver_lock": receipts / (k + ".operation.json.lock"),
            "project_lock": p / "state/box-control.lock",
            "dns": p / "state/mounts/persistent" / value["storage_id"] /
                   "certificate-data/dns"}


def writable_paths(value):
    p = paths(value)
    keys = ("records", "receipts", "project_lock", "dns") if value["operation"] == "receive" \
        else ("receipts", "provision_lock", "project_lock")
    return tuple((key, p[key]) for key in keys)


def inode_identity(st):
    return dict(dev=st.st_dev, ino=st.st_ino, uid=st.st_uid, gid=st.st_gid,
                mode=stat.S_IMODE(st.st_mode))


def verify_inode(value, key, st):
    require(inode_identity(st) == value["identities"][key])
    if key in ("records", "receipts"):
        require(stat.S_ISDIR(st.st_mode) and (st.st_uid, st.st_gid) == (0, 0)
                and stat.S_IMODE(st.st_mode) == 0o700)
    elif key == "dns":
        require(stat.S_ISDIR(st.st_mode) and (st.st_uid, st.st_gid) ==
                (value["uid"], value["gid"]) and stat.S_IMODE(st.st_mode) == 0o700)
    elif key == "project":
        require(stat.S_ISDIR(st.st_mode))
    else:
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
        if key != "project_lock":
            require((st.st_uid, st.st_gid) == (0, 0)
                    and stat.S_IMODE(st.st_mode) == 0o600)
        else:
            require(not st.st_mode & 0o022)


def open_path(path, *, directory):
    """Open selected existing path without following any ancestor symlink."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in path.parts[1:-1]:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        return os.open(path.name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=fd)
    finally:
        os.close(fd)


def read_protected(path, limit=65536):
    """Reopen names in live directory views; do not retain stale file binds."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in path.parts[1:-1]:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            require(st.st_uid == 0 and st.st_gid == 0 and not st.st_mode & 0o022)
        f = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                    os.O_CLOEXEC, dir_fd=fd)
        try:
            st = os.fstat(f)
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                    and (st.st_uid, st.st_gid) == (0, 0)
                    and stat.S_IMODE(st.st_mode) == 0o600 and 0 < st.st_size <= limit)
            raw = os.read(f, limit+1)
            fields = lambda x: (inode_identity(x), x.st_size, x.st_mtime_ns, x.st_ctime_ns)
            require(len(raw) == st.st_size and fields(st) == fields(os.fstat(f))
                    == fields(os.stat(path.name, dir_fd=fd, follow_symlinks=False)))
            return raw
        finally:
            os.close(f)
    finally:
        os.close(fd)


def selection_path(project):
    return RUNTIME / "operations" / (digest(str(project).encode()) + ".json")


@contextmanager
def selected(project, operation, *, request_id=None):
    path = selection_path(project.path)
    raw = read_protected(path)
    runtime_raw = read_protected(RUNTIME / "approval.json")
    value = parse(raw, runtime_raw)
    require(value["project"] == str(project.path) and value["operation"] == operation
            and (operation != "recover" or value["request_id"] == request_id))
    require(_ACTIVE.get() is None)
    token = _ACTIVE.set((value, raw, runtime_raw))
    try:
        check_live(project)
        yield value
    finally:
        _ACTIVE.reset(token)


def check_live(project, *, profile=None, authorization=None, grant=None, request_id=None):
    active = _ACTIVE.get()
    require(active is not None)
    value, raw, runtime_raw = active
    require(value["project"] == str(project.path)
            and read_protected(selection_path(project.path)) == raw
            and read_protected(RUNTIME / "approval.json") == runtime_raw)
    for key, path in paths(value).items():
        fd = open_path(path, directory=key in ("project", "records", "receipts", "dns"))
        try:
            verify_inode(value, key, os.fstat(fd))
        finally:
            os.close(fd)
    if profile is not None:
        require(digest(canonical(profile)) == value["profile_sha256"]
                and all(profile[k] == value[k] for k in
                        ("project", "host_id", "installation_id", "state_volume_id",
                         "host_fingerprint", "grant_id", "storage_id"))
                and profile["consumer_uid"] == value["uid"])
    if authorization is not None:
        require(digest(canonical(authorization)) == value["authorization_sha256"])
    if grant is not None:
        require(grant["grant_id"] == value["grant_id"] and
                grant["uid"] == value["uid"] and grant["gid"] == value["gid"])
    if request_id is not None and value["operation"] != "receive":
        require(request_id == value["request_id"])
    return value


def verify_active_lock(path, st):
    active = _ACTIVE.get()
    if active is not None:
        value = active[0]
        for key in ("provision_lock", "receiver_lock", "project_lock"):
            if paths(value)[key] == path:
                verify_inode(value, key, st)
                return
        require(False)
