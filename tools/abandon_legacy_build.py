"""Offline historical build disposition; not an execution or daemon RPC.

Run only as the explicitly authorized Host administrator with the original
Project and ALL controller/producer writers fenced for the entire operation.
Never invoke a build start, cleanup, cancel, registration, forget or producer
continuation. The terminal outcome remains unknown.
"""
from __future__ import annotations

from contextlib import contextmanager
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time

from zog.box_control.durability import replace_json, synchronize_directory
from zog.box_control.project import Project
from zog.root_control.build import BuildBackend
from zog.root_control.systemd import BusctlSystemdBackend

APPROVAL = Path("/etc/zog/build-abandonment/approval.json")
STORE = Path("/var/lib/zog/build-resources")
SCHEMA = "zog-historical-build-abandonment-approval-v1"
RECEIPT = "zog-historical-build-abandonment-v2"
RECORD_LIMIT = 2 * 1024 * 1024
RECEIPT_LIMIT = 16 * 1024 * 1024
REQUEST_ID = re.compile(r"r1-[0-9a-f]+-[0-9a-f]{32}-[0-9a-f]{64}\Z")
RECOVERY_MARKERS = ("mutation-incomplete.json", "session-recovery-pending.json",
                    "build-pruning.json", "retention-incomplete.json")
ID = re.compile(r"[0-9a-f]{32}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
ENV = {"PATH": "/usr/bin:/usr/sbin", "LANG": "C", "LC_ALL": "C"}
FILES = ("job", "resource", "privileged_job", "registration")


class AbandonmentHold(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise AbandonmentHold(message)


def require_root():
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0,
            "offline root administrator required")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate metadata key")
        result[key] = value
    return result


def decode(raw):
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict, "invalid record")
    return value


def read_record(path, *, owner=None, private=False, limit=RECORD_LIMIT):
    """No-follow, regular, single-link, exact bounded snapshot."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and 0 < info.st_size <= limit, "unsafe record")
        if owner is not None:
            require((info.st_uid, info.st_gid) == owner, "record owner differs")
        if private:
            require(stat.S_IMODE(info.st_mode) == 0o600, "record mode differs")
        raw = os.read(fd, info.st_size + 1)
        after = os.fstat(fd)
        named = path.lstat()
        fields = lambda st: (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
                             st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        require(len(raw) == info.st_size and fields(info) == fields(after) == fields(named),
                "record changed during read")
        return raw, decode(raw)
    finally:
        os.close(fd)


def missing(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def trusted_directory(path, owner):
    for current in (*reversed(path.parents), path):
        info = current.lstat()
        require(stat.S_ISDIR(info.st_mode), "unsafe directory ancestry")
        # All production ancestors of the privileged store/approval are
        # root-owned. Tests exercise this check with synthetic current-owner
        # storage beneath a separate temporary directory.
        if owner is not None:
            require(info.st_uid == owner and not info.st_mode & 0o022,
                    "untrusted privileged ancestry")


def load_approval(raw):
    value = decode(raw)
    require(set(value) == {"schema", "operation", "project", "job_id", "resource_id",
        "expected_sha256", "original_boot_id", "original_invocation_id",
        "authorization_reference", "quiesced_units", "controller_sockets",
        "host_machine_id", "project_identity", "store_identity"}
        and value["schema"] == SCHEMA
        and value["operation"] == "abandon-unknown-retain-records",
        "invalid abandonment approval")
    require(all(type(value[k]) is str and ID.fullmatch(value[k])
                for k in ("job_id", "resource_id")), "invalid exact build identities")
    require(type(value["expected_sha256"]) is dict
            and set(value["expected_sha256"]) == set(FILES)
            and all(type(v) is str and SHA.fullmatch(v)
                    for v in value["expected_sha256"].values()), "missing approved record digests")
    require(all(type(value[k]) is str and value[k] for k in
                ("original_boot_id", "original_invocation_id", "authorization_reference")),
            "missing original identity or authorization")
    require(type(value["host_machine_id"]) is str and ID.fullmatch(value["host_machine_id"]),
            "missing selected Host machine identity")
    for key in ("project_identity", "store_identity"):
        pair = value[key]
        require(type(pair) is dict and set(pair) == {"device", "inode"}
                and all(type(n) is int and n > 0 for n in pair.values()),
                "invalid selected storage identity")
    p = Path(value["project"])
    require(p.is_absolute() and str(p) == value["project"] and p == p.resolve()
            and p != Path("/"), "Project is not the approved canonical path")
    require(type(value["quiesced_units"]) is list and bool(value["quiesced_units"])
            and all(type(n) is str and re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", n)
                    for n in value["quiesced_units"]), "missing maintenance unit fence")
    require(type(value["controller_sockets"]) is list
            and "/run/zog/root-control.sock" in value["controller_sockets"]
            and all(type(n) is str and n.startswith("/run/") and
                    str(Path(n)) == n and ".." not in Path(n).parts
                    for n in value["controller_sockets"]), "missing controller socket fence")
    return value


def host_machine_id():
    return Path("/etc/machine-id").read_text().strip()


def inode_identity(path):
    info = path.lstat()
    return {"device": info.st_dev, "inode": info.st_ino}


def check_offline(approval):
    # A private administrative maintenance window is an external prerequisite.
    # These checks additionally refuse currently active configured services
    # and any listed bound socket, including an alternate historical endpoint.
    for name in approval["quiesced_units"]:
        result = subprocess.run(["/usr/bin/systemctl", "show", name,
            "--property=LoadState,ActiveState,SubState,MainPID,ControlPID"],
            env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=15, check=True)
        props = dict(line.split("=", 1) for line in result.stdout.splitlines())
        require(props.get("LoadState") == "loaded" and
                props.get("ActiveState") == "inactive" and
                props.get("SubState") == "dead" and
                props.get("MainPID") == props.get("ControlPID") == "0",
                "maintenance service is not stopped")
    sockets = Path("/proc/net/unix").read_text().splitlines()[1:]
    require(not any(len(parts := line.split(maxsplit=7)) == 8 and
                    parts[7] in approval["controller_sockets"] for line in sockets),
            "controller socket remains bound")


@contextmanager
def existing_project_lock(path):
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "unsafe original Project lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        named = path.lstat()
        require((info.st_dev, info.st_ino) == (named.st_dev, named.st_ino),
                "Project lock changed")
        yield
    finally:
        os.close(fd)


def no_mounts(path):
    def unescape(s):
        return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), s)
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mount = Path(unescape(line.split()[4]))
        require(mount != path and not mount.is_relative_to(path),
                "release tree contains a mount")


def verify_no_writer(backend, project, units):
    for unit in units:
        observed = backend.systemd.observe(project_root=project.path, unit_name=unit)
        require(observed.get("exists") is False, "historical unit still present")
    # An unloaded service alone is not evidence of an empty cgroup.
    # Inspect exact surviving cgroup basenames in the actual Host hierarchy.
    group_root = Path("/sys/fs/cgroup")
    require((group_root / "cgroup.controllers").is_file(), "unverified cgroup v2 hierarchy")
    def fail(exc):
        raise exc
    for directory, names, _ in os.walk(group_root, onerror=fail, followlinks=False):
        for name in names:
            if name in units:
                group = Path(directory) / name
                values = dict(line.split() for line in (group / "cgroup.events").read_text().splitlines())
                require(values.get("populated") == "0", "historical cgroup still populated")
    result = subprocess.run(["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager"],
                            env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, timeout=15, check=True)
    require(not any(any(field in units for field in line.split())
                    for line in result.stdout.splitlines()), "historical unit job queued")


def validate_original(records, approval):
    j, r, p, reg = (records[k] for k in FILES)
    jid, rid = approval["job_id"], approval["resource_id"]
    require(j.get("schema") == r.get("schema") == reg.get("schema") == 1
            and p.get("schema", 1) == 1
            and all("execution_contract" not in v and "execution_identity" not in v
                    for v in (j, r, p, reg)), "not historical records")
    require(j.get("entity") == "job:" + jid and j.get("job_id") == p.get("job_id") == jid
            and r.get("entity") == "resource:" + rid
            and r.get("resource_id") == reg.get("resource_id") == rid
            and j["request"] == p["request"] and j["request"]["build_root_id"] == rid
            and r["intent"] == reg["intent"], "original controller bindings differ")
    require(j.get("state") == "completed" and j.get("outcome") == "unknown"
            and j.get("cancel_requested") is True
            and j.get("process_cleanup_complete") is True
            and p.get("process_cleanup_complete") is True
            and j.get("resources_released") is False
            and j.get("completed_at") is not None
            and j.get("exit_code") is None and j.get("signal") is None
            and j.get("boot_id") == approval["original_boot_id"]
            and j.get("invocation_id") == approval["original_invocation_id"]
            and r.get("state") == reg.get("state") == "ready"
            and "released_at" not in r,
            "unknown-outcome abandonment prerequisites differ")
    request_id = j.get("request_id")
    require(type(request_id) is str and REQUEST_ID.fullmatch(request_id)
            and digest(request_id.encode("ascii"))[:32] == jid
            and j.get("runtime_id") == "build-" + jid,
            "historical request or runtime identity differs")
    require(p.get("start_attempted") is True
            and type(p.get("resolved_executable")) is str
            and p["resolved_executable"] == j.get("resolved_executable"),
            "historical start binding differs")
    prefix = "zog-" + Path(approval["project"]).name + "-build" + jid
    require(j.get("unit_name") == p.get("unit_name") == prefix + ".service"
            and j.get("slice_name") == p.get("slice_name") == prefix + ".slice",
            "historical unit identity differs")


def allowed_versions(original, released_at):
    return {"job": (original["job"], dict(original["job"], resources_released=True)),
            "resource": (original["resource"],
                         dict(original["resource"], state="released", released_at=released_at)),
            "privileged_job": (original["privileged_job"],),
            "registration": (original["registration"],
                             dict(original["registration"], state="releasing"),
                             dict(original["registration"], state="released"))}


def serialized(value):
    # Exact encoding of the selected box-control durability.replace_json.
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def original_bytes(record, approval):
    snapshots = record["original_bytes"]
    require(type(snapshots) is dict and set(snapshots) == set(FILES),
            "missing exact original snapshots")
    result = {}
    for key, encoded in snapshots.items():
        require(type(encoded) is str and len(encoded) <= 4 * ((RECORD_LIMIT + 2) // 3),
                "invalid original snapshot")
        raw = base64.b64decode(encoded, validate=True)
        require(0 < len(raw) <= RECORD_LIMIT
                and base64.b64encode(raw).decode("ascii") == encoded
                and digest(raw) == approval["expected_sha256"][key],
                "original snapshot digest differs")
        result[key] = raw
    return result


def require_clear_recovery(project):
    # Under the original Project lock: even a pre-rename temporary or
    # dangling symlink is evidence. Do not parse, clear or resume it.
    for entry in project.state_dir.iterdir():
        require(not any(entry.name == name or
                        entry.name.startswith(name + ".")
                        for name in RECOVERY_MARKERS),
                "unresolved controller recovery marker or sidecar")


def replacement_parent(path, owner):
    info = path.parent.lstat()
    require(stat.S_ISDIR(info.st_mode)
            and (not info.st_mode & stat.S_ISGID or info.st_gid == owner[1]),
            "replacement parent would change record group")


def barrier(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    synchronize_directory(path.parent)


def advance(path, current, desired):
    if current != desired:
        replace_json(path, desired)
    # A previously visible rename may have failed its directory barrier.
    barrier(path)


def abandon(approval_raw, *, backend):
    require_root()
    approval = load_approval(approval_raw)
    check_offline(approval)
    project = Project(Path(approval["project"]))
    project.require_state_allowed()
    trusted_directory(project.path, None)
    project._validate_controller_state()
    jid, rid = approval["job_id"], approval["resource_id"]
    path = backend.resource_path(project.path, rid)
    trusted_directory(path, os.geteuid())
    require(host_machine_id() == approval["host_machine_id"]
            and inode_identity(project.path) == approval["project_identity"]
            and inode_identity(path.parent) == approval["store_identity"],
            "selected Host or Project/store identity differs")
    owner = (os.geteuid(), os.getegid())
    paths = {"job": project.state_dir / "build-job" / (jid + ".json"),
             "resource": project.state_dir / "build-resource" / (rid + ".json"),
             "privileged_job": path / "jobs" / (jid + ".json"),
             "registration": path / "registration.json"}
    marker = path.with_name(rid + ".abandonment.json")
    with existing_project_lock(project.lock_file):
        project.require_state_allowed()
        project._validate_controller_state()
        require(inode_identity(project.path) == approval["project_identity"]
                and inode_identity(path.parent) == approval["store_identity"],
                "selected storage changed")
        check_offline(approval)
        require_clear_recovery(project)
        for item in (*paths.values(), marker):
            replacement_parent(item, owner)
        require(all(entry.suffix == ".json" for entry in paths["resource"].parent.iterdir()),
                "partial local resource evidence")
        require(missing(backend._forget_path(path)), "existing forget intent")
        require(all(p == marker for p in path.parent.iterdir()
                    if p.name.startswith(rid + ".")), "unexpected resource sidecar")
        require({p.name for p in path.iterdir()} <= {"registration.json", "jobs",
                    "root", "permission-test-null"}, "unexpected resource entry")
        trusted_directory(paths["privileged_job"].parent, os.geteuid())
        # This intentionally supports exactly one related job, not broad
        # abandonment of a resource shared with other retained operations.
        require(set(p.name for p in paths["privileged_job"].parent.iterdir()) ==
                {jid + ".json"}, "other or partial privileged job evidence")
        related = []
        for entry in paths["job"].parent.iterdir():
            require(entry.suffix == ".json", "partial local job evidence")
            _, other = read_record(entry)
            if other["request"]["build_root_id"] == rid:
                related.append(entry)
        require(related == [paths["job"]], "other related local job evidence")
        current = {}
        raw = {}
        for key, item in paths.items():
            raw[key], current[key] = read_record(item, owner=owner, private=True)
        if missing(marker):
            require(all(digest(raw[k]) == approval["expected_sha256"][k] for k in FILES),
                    "approved snapshot differs")
            original = current
            validate_original(original, approval)
            record = {"schema": RECEIPT, "approval_sha256": digest(approval_raw),
                      "original_bytes": {k: base64.b64encode(raw[k]).decode("ascii")
                                         for k in FILES},
                      "original_sha256": approval["expected_sha256"],
                      "released_at": int(time.time()), "state": "intent"}
        else:
            marker_raw, record = read_record(marker, owner=owner, private=True, limit=RECEIPT_LIMIT)
            require(set(record) == {"schema", "approval_sha256", "original_bytes",
                    "original_sha256", "released_at", "state"}
                    and record["schema"] == RECEIPT
                    and record["approval_sha256"] == digest(approval_raw)
                    and record["original_sha256"] == approval["expected_sha256"]
                    and record["state"] in ("intent", "released")
                    and type(record["released_at"]) is int and record["released_at"] > 0,
                    "abandonment intent differs")
            require(marker_raw == serialized(record), "abandonment intent bytes differ")
        approved_bytes = original_bytes(record, approval)
        original = {k: decode(approved_bytes[k]) for k in FILES}
        validate_original(original, approval)
        versions = allowed_versions(original, record["released_at"])
        exact_versions = {k: (approved_bytes[k], *(serialized(v) for v in versions[k][1:]))
                          for k in FILES}
        require(all(raw[k] in exact_versions[k] for k in FILES),
                "retained record bytes changed")
        # Require a consistent forward-only transition prefix.
        j = raw["job"] == exact_versions["job"][1]
        r = raw["resource"] == exact_versions["resource"][1]
        reg = current["registration"]["state"]
        require((reg == "ready" or j) and (not r or reg == "released")
                and (record["state"] != "released" or (j and r and reg == "released")),
                "inconsistent abandonment progress")
        verify_no_writer(backend, project, (original["privileged_job"]["unit_name"],
                                            original["privileged_job"]["slice_name"]))
        imported = path / "root"
        node = path / "permission-test-null"
        no_mounts(path)
        require(reg != "ready" or not missing(imported), "ready import is unexpectedly missing")
        if not missing(imported):
            st = imported.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                    and reg != "released", "unexpected imported root")
            require(shutil.rmtree.avoids_symlink_attacks, "unsafe recursive removal")
        if not missing(node):
            st = node.lstat()
            require(stat.S_ISCHR(st.st_mode) and st.st_rdev == os.makedev(1, 3)
                    and (st.st_uid, st.st_gid) == owner and st.st_nlink == 1
                    and reg != "released", "unexpected private device")
        # No destructive change before durable protected intent. Never prune
        # the record, privileged job, journal evidence, or producer output.
        if missing(marker):
            replace_json(marker, record)
        barrier(marker)
        advance(paths["job"], current["job"], versions["job"][1])
        if reg != "released":
            advance(paths["registration"], current["registration"], versions["registration"][1])
            if not missing(imported):
                shutil.rmtree(imported)
            if not missing(node):
                node.unlink()
            synchronize_directory(path)
            advance(paths["registration"], versions["registration"][1], versions["registration"][2])
        else:
            synchronize_directory(path)
            barrier(paths["registration"])
        advance(paths["resource"], current["resource"], versions["resource"][1])
        final = dict(record, state="released")
        advance(marker, record, final)
        return {"job_id": jid, "resource_id": rid, "outcome": "unknown",
                "process_cleanup_complete": True, "resources_released": True,
                "resource_state": "released", "producer_output_accepted": False}


def main():
    import sys
    require_root()
    require(len(sys.argv) == 1 and sys.flags.isolated and sys.flags.dont_write_bytecode,
            "trusted isolated launcher required")
    trusted_directory(APPROVAL.parent, 0)
    raw, _ = read_record(APPROVAL, owner=(0, 0), private=True)
    result = abandon(raw, backend=BuildBackend(BusctlSystemdBackend(), STORE))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (AbandonmentHold, OSError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError):
        raise SystemExit("historical build abandonment HOLD; retain original records") from None
