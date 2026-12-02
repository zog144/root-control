"""Root-only, independent receiver runtime launcher candidate.

Run with trusted OS Python -I -S -B, not the candidate interpreter.
Only the isolated runtime-check operation is currently enabled. No credential
operation or activation grant is manufactured by this program.
"""
from contextlib import contextmanager, ExitStack
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys

APPROVAL = Path("/etc/zog/receiver-runtime/approval.json")
MANIFEST = Path("/etc/zog/receiver-runtime/manifest.json")
CAPSULE = Path("/run/zog/receiver-runtime/capsule")
VERIFIER = Path("/usr/libexec/zog/verify_issuer_receiver_capsule.py")
MIGRATION_BINDINGS = Path("/etc/zog/receiver-runtime/migrations")
MIGRATION_JOURNALS = Path("/state/host-install/issuer-record-migrations")
MIGRATION_KIND = "zog-issuer-record-migration-v1"
MIGRATION_BINDING_SCHEMA = "zog-issuer-receiver-migration-binding-v1"
VERIFIER_BLOB = "9ae99cc759419b578d7c8563bb03af2f2638cca7"
VERIFIER_SHA256 = "6116807c52d29dec5059928d7058aba7d3e65224dd9b2c0f35e54ed943604f4c"
SUCCESSOR_VERIFIER = Path("/usr/libexec/zog/verify_issuer_receiver_successor_capsule.py")
SUCCESSOR_VERIFIER_BLOB = "b70444e4cd5659254ae1d970be79b25a2a661ca9"
SUCCESSOR_VERIFIER_SHA256 = "a1d733a863456fe46e3091389c26352fccf53064767a96bf3a0cb0172a37d748"
SUCCESSOR_SOURCE = "dc5838514ec4c35ebd6681ab593230e2e983eb3f"
SUCCESSOR_DIAGNOSTIC_MANIFEST = "5c68189924a7a16b7f25f2e692a3036d7c5c68205d630f6420ffa358b115194c"
SUCCESSOR_SENTINEL = "7eff4bcfa4e1285e8cd8ec1e9eb813d70292a751f9aee6d0f33c979ceb2ed0fc"
SUCCESSOR_TRAP = "bc5e9d479eff8d4a477845e962ccedf2c1528d069c082bbb82af45ea6b92171d"
DMSETUP = "/usr/sbin/dmsetup"
READELF = "/usr/bin/readelf"
SCHEMA = "zog-issuer-receiver-launch-approval-v1"
CAPSULE_SCHEMA = "zog-issuer-receiver-preimport-capsule-v1"
CAPSULE_V2 = "zog-issuer-receiver-preimport-capsule-v2"
RELOCATION_POLICY = "zog.receiver-wheel.data-relocation.jmespath-1.1.0.v1"
RELOCATION_RECEIPT = "01abf9e9873652e98b4a046d6954cccf37415103d5c96a840f1275d52d1d47ad"
PYTHON = "/usr/bin/python3.12"
PATHS = ["/usr/lib/python3.12", "/usr/lib/python3.12/lib-dynload",
         "/opt/zog/receiver-site"]
ENV = {"PATH": "/usr/bin:/usr/sbin", "LANG": "C", "LC_ALL": "C"}
HEX = re.compile(r"[0-9a-f]{64}\Z")
LIB_DIRS = ("lib64", "usr/lib64", "lib", "usr/lib",
            "lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu")
# These are not an authorization to deliver a real credential.
PRODUCTION_ACTIVATION = False


class Hold(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise Hold(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def unique(pairs):
    value = {}
    for k, v in pairs:
        require(k not in value, "duplicate approval key")
        value[k] = v
    return value


def approval(raw):
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict and canonical(value) == raw and set(value) == {
        "schema", "operation", "manifest_sha256", "verifier_sha256",
        "verity_root_hash", "verity_table_sha256", "python_soabi"},
        "invalid closed launch approval")
    require(value["schema"] == SCHEMA and value["operation"] == "runtime-check",
            "operation not enabled by launcher")
    for k in ("manifest_sha256", "verifier_sha256", "verity_root_hash",
              "verity_table_sha256"):
        require(type(value[k]) is str and HEX.fullmatch(value[k]),
                "invalid approval digest")
    require(value["python_soabi"] == "cpython-312-x86_64-linux-gnu",
            "unsupported approved Python ABI")
    return value


def protected(st, directory):
    require((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
            and st.st_uid == st.st_gid == 0 and not st.st_mode & 0o7022
            and (directory or st.st_nlink == 1), "unprotected launcher input")


def open_dir(path):
    require(path.is_absolute() and path == Path(os.path.normpath(path)),
            "noncanonical launcher path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        protected(os.fstat(fd), True)
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            protected(os.fstat(fd), True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_protected(path, limit, private=False):
    parent = open_dir(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            protected(before, False)
            require(not private or stat.S_IMODE(before.st_mode) == 0o600,
                    "approval is not private")
            require(before.st_size <= limit, "launcher input too large")
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode,
                                s.st_uid, s.st_gid, s.st_mtime_ns, s.st_ctime_ns)
            require(len(raw) == before.st_size and fields(before) == fields(after)
                    == fields(named), "launcher input changed")
            return raw
    finally:
        os.close(parent)


def mountinfo(raw):
    result = []
    for line in raw.splitlines():
        left, right = line.split(" - ", 1)
        a, b = left.split(), right.split()
        require(len(a) >= 6 and len(b) == 3, "invalid mountinfo")
        decode = lambda s: re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), s)
        result.append(dict(id=int(a[0]), device=a[2], root=decode(a[3]),
                           path=decode(a[4]), options=set(a[5].split(",")),
                           propagation=a[6:], fs=b[0], super=set(b[2].split(","))))
    return result


def selected_mount(rows, path, mount_id):
    matches = [r for r in rows if r["id"] == mount_id]
    require(len(matches) == 1, "selected mount missing")
    m = matches[0]
    require(m["path"] == str(path) and m["root"] == "/" and
            m["fs"] in {"ext4", "squashfs", "erofs"} and
            "ro" in m["options"] and "ro" in m["super"] and
            not m["propagation"], "capsule is not a private read-only filesystem")
    require(not any(r["path"].startswith(str(path) + "/") or
                    (r["path"] == str(path) and r["id"] != mount_id)
                    for r in rows), "nested or shadow capsule mount")
    require(not any(r["device"] == m["device"] and
                    ("rw" in r["options"] or "rw" in r["super"]) for r in rows),
            "writable capsule device alias")
    require(re.fullmatch(r"[0-9]+:[0-9]+", m["device"]), "invalid mount device")
    return m


def verity_table(table, status, approved):
    # Restrict v1 to a single strict verity target, no optional ignore/restart
    # behavior, no FEC, no alternate root-hash algorithm.
    require(digest(table.encode("ascii")) == approved["verity_table_sha256"],
            "verity table differs from approval")
    fields = table.split()
    require(len(fields) in (13, 14) and fields[0] == "0" and
            fields[2:4] == ["verity", "1"] and fields[10] == "sha256" and
            fields[11] == approved["verity_root_hash"] and
            (len(fields) == 13 or fields[13] == "0") and
            all(fields[i].isdigit() and int(fields[i]) > 0 for i in (1, 6, 7, 8))
            and fields[9].isdigit(), "unsupported or unapproved verity target")
    require(status.split() == [fields[0], fields[1], "verity", "V"],
            "verity device is not reporting verified status")


def command(argv):
    result = subprocess.run(argv, env=ENV, cwd="/", stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=False, timeout=30)
    require(result.returncode == 0 and not result.stderr and
            len(result.stdout) <= 4 * 1024 * 1024,
            "trusted runtime inspection command failed")
    return result.stdout.decode("ascii", errors="strict")


def mount_identity(fd, approved):
    info = Path("/proc/self/fdinfo/" + str(fd)).read_text()
    ids = re.findall(r"^mnt_id:\s+([0-9]+)$", info, re.M)
    require(len(ids) == 1, "cannot determine descriptor mount identity")
    m = selected_mount(mountinfo(Path("/proc/self/mountinfo").read_text()),
                       CAPSULE, int(ids[0]))
    st = os.fstat(fd)
    require(m["device"] == f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}",
            "mount descriptor device differs")
    device = Path("/sys/dev/block") / m["device"]
    require((device / "ro").read_text().strip() == "1" and
            (device / "dm/uuid").read_text().strip().startswith("CRYPT-VERITY-"),
            "capsule is not an approved read-only verity mapping")
    major, minor = m["device"].split(":")
    selector = ["--major", major, "--minor", minor]
    verity_table(command([DMSETUP, "table", *selector]),
                 command([DMSETUP, "status", *selector]), approved)
    return (m["id"], st.st_dev, st.st_ino)


def verifier_selection(approved):
    """The external approval selects one reviewed verifier, never a fallback."""
    selected = approved["verifier_sha256"]
    if selected == VERIFIER_SHA256:
        return VERIFIER, VERIFIER_BLOB, False
    if selected == SUCCESSOR_VERIFIER_SHA256:
        return SUCCESSOR_VERIFIER, SUCCESSOR_VERIFIER_BLOB, True
    raise Hold("independent verifier source differs")


def verifier(raw, approved, manifest):
    path, blob, successor = verifier_selection(approved)
    require(digest(raw) == approved["verifier_sha256"] and
            hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw,
                         usedforsecurity=False).hexdigest() == blob,
            "independent verifier source differs")
    require(digest(manifest) == approved["manifest_sha256"],
            "independent manifest differs")
    # The only evaluated code is the independently pinned host-install
    # verifier, in this already trusted OS interpreter. No target import.
    namespace = {"__name__": "_pinned_capsule_verifier", "__file__": str(path)}
    exec(compile(raw, str(path), "exec"), namespace)
    report = namespace["verify"](str(CAPSULE), manifest, approved["manifest_sha256"])
    validate_report(report, manifest, approved)
    if successor:
        validate_successor_report(report, manifest)
    return report


def validate_successor_report(report, manifest):
    value = json.loads(manifest, object_pairs_hook=unique)
    require(value["schema"] == report["schema"] == CAPSULE_V2
            and value["source_revisions"]["root-control"] == SUCCESSOR_SOURCE
            and report["wheel_count"] == 25
            and report["installed_member_count"] == 2907
            and report["noninstalled_member_count"] == 1,
            "unexpected successor verifier report")


def reject_successor_diagnostic(manifest):
    """Diagnostic bytes may be verified offline but never launched."""
    value = json.loads(manifest, object_pairs_hook=unique)
    require(digest(manifest) != SUCCESSOR_DIAGNOSTIC_MANIFEST
            and all(row.get("sha256") not in (SUCCESSOR_SENTINEL, SUCCESSOR_TRAP)
                    for name, row in value["files"].items() if name.startswith("rootfs/")),
            "diagnostic successor runtime cannot launch")


def validate_report(report, manifest, approved):
    """Select the explicit manifest/report pair, never infer v2 from extra fields."""
    value = json.loads(manifest, object_pairs_hook=unique)
    schema = value["schema"]
    require(schema in (CAPSULE_SCHEMA, CAPSULE_V2), "unsupported capsule schema")
    extra = {"relocation_policy", "relocation_receipt_sha256", "noninstalled_member_count"}
    fields = {"schema", "manifest_sha256", "inventory_sha256", "wheel_count",
              "installed_member_count", "interpreter_sha256", "launch_python_flags",
              "allowed_import_paths", "target_interpreter_executed", "receiver_imported",
              "native_immutable_mount_verified", "production_activation_authorized"}
    require(type(report) is dict and set(report) ==
            (fields | extra if schema == CAPSULE_V2 else fields)
            and report["schema"] == schema
            and digest(manifest) == report["manifest_sha256"] == approved["manifest_sha256"]
            and report["inventory_sha256"] == digest(canonical(value["files"]))
            and report["interpreter_sha256"] ==
                value["files"]["rootfs" + PYTHON]["sha256"]
            and type(report["wheel_count"]) is int
            and report["wheel_count"] == len(value["wheels"]) > 0
            and type(report["installed_member_count"]) is int
            and report["installed_member_count"] == sum(
                p.startswith("rootfs/opt/zog/receiver-site/") and row["kind"] == "file"
                for p, row in value["files"].items())
            and report["installed_member_count"] > 0
            and report["launch_python_flags"] == ["-I", "-S", "-B"]
            and report["allowed_import_paths"] == PATHS
            and all(report[k] is False for k in ("target_interpreter_executed",
                "receiver_imported", "native_immutable_mount_verified",
                "production_activation_authorized")), "unexpected verifier result")
    if schema == CAPSULE_V2:
        require(value.get("relocation_receipt_sha256") == RELOCATION_RECEIPT
                == report["relocation_receipt_sha256"]
                and report["relocation_policy"] == RELOCATION_POLICY
                and type(report["noninstalled_member_count"]) is int
                and report["noninstalled_member_count"] == 1,
                "unexpected v2 relocation result")
    else:
        require("relocation_receipt_sha256" not in value, "v1 relocation is not supported")


def elf_dependencies(output):
    require("ELF64" in output and "little endian" in output and
            "Advanced Micro Devices X86-64" in output, "unsupported ELF ABI")
    require(not re.search(r"\((?:RPATH|RUNPATH|AUDIT|DEPAUDIT|FILTER|AUXILIARY)\)", output),
            "unsupported dynamic loader search or audit directive")
    interpreters = re.findall(r"\[Requesting program interpreter: ([^\]]+)\]", output)
    require(len(interpreters) <= 1, "ambiguous ELF interpreter")
    needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", output)
    require(len(needed) == len(re.findall(r"\(NEEDED\)", output)) and
            all(re.fullmatch(r"[A-Za-z0-9_.+-]+", n) and n not in (".", "..")
                for n in needed), "invalid ELF dependency name")
    return (interpreters[0] if interpreters else None, needed)


def inspect_elf(manifest):
    rows = json.loads(manifest, object_pairs_hook=unique)["files"]
    files = {name[len("rootfs/"):]: row for name, row in rows.items()
             if name.startswith("rootfs/") and row["kind"] == "file"}
    require(not any(p in files for p in ("etc/ld.so.preload", "etc/ld.so.cache",
                "etc/ld.so.conf", "usr/pyvenv.cfg", "usr/bin/pyvenv.cfg",
                "pyvenv.cfg")), "unsupported loader or interpreter override")
    elves = {}
    for p in sorted(files):
        with (CAPSULE / "rootfs" / p).open("rb") as stream:
            magic = stream.read(4)
        if magic == b"\x7fELF":
            elves[p] = elf_dependencies(command(
                [READELF, "-W", "-h", "-l", "-d", str(CAPSULE / "rootfs" / p)]))
    target = PYTHON.lstrip("/")
    require(target in elves and elves[target][0], "target Python is not dynamic ELF")
    for interp, needed in elves.values():
        if interp:
            require(interp.startswith("/") and interp.lstrip("/") in elves and
                    interp == "/" + str(Path(interp.lstrip("/"))),
                    "ELF interpreter not in verified runtime")
        for name in needed:
            choices = [d + "/" + name for d in LIB_DIRS if d + "/" + name in elves]
            require(len(choices) == 1, "ELF dependency absent or ambiguous")
    return len(elves)


# Constant bootstrap; no user-supplied command/module/args. Even the production
# receiver remains disabled. No credential/Project/STATE or host socket mounts.
BOOTSTRAP = r"""
import sys
expected = ['/usr/lib/python312.zip', '/usr/lib/python3.12',
            '/usr/lib/python3.12/lib-dynload']
if (sys.version_info[:2] != (3, 12) or sys.executable != '/usr/bin/python3.12'
        or not sys.flags.isolated or not sys.flags.no_site
        or not sys.flags.dont_write_bytecode or sys.path != expected):
    raise SystemExit('receiver runtime startup differs')
sys.path[:] = expected[1:] + ['/opt/zog/receiver-site']
import os, sysconfig, ssl, hashlib, requests, cryptography
from zog.root_control import issuer_https_receiver
if (sysconfig.get_config_var('SOABI') != 'cpython-312-x86_64-linux-gnu'
        or os.path.lexists(expected[0]) or issuer_https_receiver.LIVE_NETWORK_ACTIVATION
        is not False):
    raise SystemExit('receiver runtime ABI or activation differs')
for module in tuple(sys.modules.values()):
    path = getattr(module, '__file__', None)
    if path is not None and not any(path.startswith(p + '/') for p in sys.path):
        raise SystemExit('receiver import outside selected runtime')
print('receiver-runtime-check: passed; production activation disabled')
"""


def private_namespaces():
    # CLONE_NEWNS | CLONE_NEWNET. The check must have no Host network.
    os.unshare(0x00020000 | 0x40000000)
    libc = ctypes.CDLL(None, use_errno=True)
    # MS_REC | MS_PRIVATE, stop propagation from/to other mount namespaces.
    require(libc.mount(None, b"/", None, ctypes.c_ulong(16384 | (1 << 18)), None)
            == 0, "cannot establish private mount propagation")


def _fd_mount(fd, rows):
    info = Path("/proc/self/fdinfo/" + str(fd)).read_text()
    ids = re.findall(r"^mnt_id:\s+([0-9]+)$", info, re.M)
    require(len(ids) == 1, "operation mount identity unavailable")
    matches = [row for row in rows if row["id"] == int(ids[0])]
    require(len(matches) == 1, "operation mount missing")
    return matches[0]


def _bind_writable(sourcefd, targetfd, target):
    """Nonrecursive bind of one existing inode in the private namespace."""
    libc = ctypes.CDLL(None, use_errno=True)
    ms_bind, ms_remount = 4096, 32
    flags = 2 | 4 | 8  # nosuid,nodev,noexec; no readonly
    src = os.fsencode("/proc/self/fd/" + str(sourcefd))
    dst = os.fsencode("/proc/self/fd/" + str(targetfd))
    require(libc.mount(src, dst, None, ctypes.c_ulong(ms_bind), None) == 0,
            "cannot bind selected operation data")
    require(libc.mount(None, os.fsencode(target), None,
                       ctypes.c_ulong(ms_bind | ms_remount | flags), None) == 0,
            "cannot restrict selected writable operation data")


def _absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise Hold("conflicting legacy or rollback migration evidence")


def _identity(path, scope, *, directory):
    fd = scope.open_path(path, directory=directory)
    try:
        st = os.fstat(fd)
        require(stat.S_ISDIR(st.st_mode) if directory else
                stat.S_ISREG(st.st_mode) and st.st_nlink == 1,
                "migration identity type differs")
        return scope.inode_identity(st)
    finally:
        os.close(fd)


def _migration_paths(project, scope):
    p = Path(project)
    require(p.is_absolute() and p != Path("/") and ".." not in p.parts,
            "invalid selected migration Project")
    k = digest(str(p).encode())
    a = scope.AUTH_ROOT
    return k, {"authority": a, "records": a / "records" / k,
               "receipts": a / "https-receipts" / k,
               "provision_lock": a / "records" / k / (k + ".lock"),
               "receiver_lock": a / "https-receipts" / k / (k + ".operation.json.lock"),
               "project_lock": p / "state/box-control.lock"}


def verify_committed_migration(project, scope, *, selection=None):
    """Read independently selected committed migration, not a launch grant.

    The protected binding is installed by the trusted owner, not the
    candidate or its operation request. Historical ledger/receipt bytes
    may advance after commitment; only the original locks and stable
    destination/backing identities remain pinned here. Current protocol
    validation and persistent native consumer/writer fences are separate.
    """
    k, paths = _migration_paths(project, scope)
    binding_path = MIGRATION_BINDINGS / (k + ".json")
    raw = read_protected(binding_path, 65536, private=True)
    binding = json.loads(raw, object_pairs_hook=unique)
    require(type(binding) is dict and canonical(binding) == raw and set(binding) ==
            {"schema", "plan", "plan_sha256", "journal_identity"}
            and binding["schema"] == MIGRATION_BINDING_SCHEMA,
            "invalid migration owner binding")
    plan = binding["plan"]
    require(type(plan) is dict and set(plan) == {"schema", "kind", "migration_id",
            "host_id", "installation_id", "state_volume_id", "project", "authority",
            "project_lock", "entries"}
            and type(plan["schema"]) is int and plan["schema"] == 1
            and plan["kind"] == MIGRATION_KIND and plan["project"] == str(project)
            and digest(canonical(plan)) == binding["plan_sha256"],
            "selected migration plan differs")
    entries = plan["entries"]
    require(type(entries) is dict and set(entries) ==
            {"provision_lock", "receiver_lock", "installed", "ledger", "operation"},
            "selected migration plan entries differ")
    journal = MIGRATION_JOURNALS / k
    j = _identity(journal, scope, directory=True)
    a = _identity(paths["authority"], scope, directory=True)
    require(j == binding["journal_identity"] and a == plan["authority"]
            and j["dev"] == a["dev"] and j["ino"] != a["ino"]
            and all((v["uid"], v["gid"], v["mode"]) == (0, 0, 0o700)
                    for v in (j, a)), "migration backing differs")
    intent = {"schema": 1, "kind": MIGRATION_KIND,
              "plan_sha256": binding["plan_sha256"]}
    require(read_protected(journal / "intent.json", 65536, private=True) == canonical(intent)
            and read_protected(journal / "epoch.json", 65536, private=True) ==
                canonical(dict(intent, epoch="per-project")),
            "migration epoch is not committed")
    for name in ("rollback.json", "rollback-intent.json"):
        _absent(journal / name)
    destinations = {key: _identity(paths[key], scope, directory=True)
                    for key in ("records", "receipts")}
    require(all((v["dev"], v["uid"], v["gid"], v["mode"]) ==
                (a["dev"], 0, 0, 0o700) for v in destinations.values())
            and read_protected(journal / "destinations.json", 65536, private=True) ==
                canonical(destinations), "migration destination pins differ")
    locks = {}
    for key in ("provision_lock", "receiver_lock", "project_lock"):
        expected = (plan["project_lock"] if key == "project_lock" else
                    {field: entries[key][field] for field in ("dev","ino","uid","gid","mode")})
        actual = _identity(paths[key], scope, directory=False)
        require(actual == expected and not actual["mode"] & 0o022,
                "original migration lock identity differs")
        if key != "project_lock":
            require((actual["dev"], actual["uid"], actual["gid"], actual["mode"]) ==
                    (a["dev"], 0, 0, 0o600), "invalid original private lock")
        locks[key] = actual
    stable = {**destinations, **locks}
    require(len({(v["dev"], v["ino"]) for v in stable.values()}) == len(stable),
            "aliased migration destination or lock")
    for suffix in (".lock", ".installed.json", ".pending.json"):
        _absent(paths["authority"] / (k + suffix))
    for suffix in (".operation.json.lock", ".credential-ledger.json", ".operation.json"):
        _absent(paths["authority"] / "https-receipts" / (k + suffix))
    for parent in (paths["authority"], paths["authority"] / "https-receipts"):
        require(not any(name.startswith("." + k) for name in os.listdir(parent)),
                "legacy migration publication remains")
    if selection is not None:
        require(all(plan[key] == selection[key] for key in
                    ("project","host_id","installation_id","state_volume_id"))
                and all(selection["identities"][key] == value
                        for key, value in stable.items()),
                "operation does not select committed migration")
    require(read_protected(binding_path, 65536, private=True) == raw
            and _identity(journal, scope, directory=True) == j
            and _identity(paths["authority"], scope, directory=True) == a,
            "migration owner binding changed")
    return {"plan_sha256": binding["plan_sha256"], "stable": stable}


@contextmanager
def authority_writer_guard(projects, scope):
    """Acquire the original provision locks for an owner-selected affected set.

    Trusted publisher must establish the COMPLETE affected Project set and
    persistent consumer fence before use. No service/network calls, no other
    locks while held. Refuse contention rather than wait or invent a lock.
    """
    projects = tuple(projects)
    require(projects and all(type(p) is str and str(Path(p)) == p for p in projects)
            and len(set(projects)) == len(projects), "invalid affected Project set")
    ordered = sorted(projects)
    before = {p: verify_committed_migration(p, scope) for p in ordered}
    with ExitStack() as stack:
        for p in ordered:
            _, paths = _migration_paths(p, scope)
            parent = open_dir(paths["provision_lock"].parent)
            try:
                fd = os.open(paths["provision_lock"].name,
                             os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=parent)
            finally:
                os.close(parent)
            stack.callback(os.close, fd)
            protected(os.fstat(fd), False)
            require(scope.inode_identity(os.fstat(fd)) ==
                    before[p]["stable"]["provision_lock"], "writer lock identity differs")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            stack.callback(fcntl.flock, fd, fcntl.LOCK_UN)
        require(all(verify_committed_migration(p, scope) == before[p] for p in ordered),
                "migration changed before authority publication")
        yield
        require(all(verify_committed_migration(p, scope) == before[p] for p in ordered),
                "migration changed during authority publication")


def apply_writable_mounts(rootfd, selection, scope):
    """Trusted pre-dispatch gate; runtime-check still never calls this stage."""
    runtime = read_protected(APPROVAL, 16384, private=True)
    operation_path = scope.selection_path(Path(selection["project"]))
    raw = read_protected(operation_path, 65536, private=True)
    require(scope.parse(raw, runtime) == selection, "operation selection differs")
    witness = verify_committed_migration(selection["project"], scope, selection=selection)
    result = _apply_writable_mounts(rootfd, selection, scope)
    require(read_protected(operation_path, 65536, private=True) == raw
            and read_protected(APPROVAL, 16384, private=True) == runtime
            and verify_committed_migration(selection["project"], scope,
                                           selection=selection) == witness,
            "operation migration changed before dispatch")
    return result


def _apply_writable_mounts(rootfd, selection, scope):
    """Overlay only the selected writable inodes onto live readonly data views.

    Future trusted operation supervisor calls this after immutable verification
    and independently admitted, private readonly data views. The scope module
    must be an independently installed/pinned trusted OS copy, not code loaded
    from an unverified candidate. Failure terminates the private namespace.
    This is not invoked by runtime-check and cannot grant native execution.
    """
    require(os.geteuid() == 0 and selection["operation"] in scope.KINDS,
            "unapproved writable operation")
    root = CAPSULE / "rootfs"
    require(os.readlink("/proc/self/fd/" + str(rootfd)) == str(root),
            "operation root descriptor differs")
    rootst = os.fstat(rootfd)
    require((rootst.st_dev, rootst.st_ino) ==
            (root.stat().st_dev, root.stat().st_ino), "operation root changed")
    def rows():
        return mountinfo(Path("/proc/self/mountinfo").read_text())
    def below(path, parent):
        return Path(path).is_relative_to(parent)
    def private_readonly_views():
        for row in rows():
            if below(row["path"], root):
                require(not row["propagation"] and "ro" in row["options"],
                        "unexpected writable or propagated operation view")
    private_readonly_views()
    selected = scope.writable_paths(selection)
    targets = {str(root / path.relative_to("/")) for _, path in selected}
    require(len(targets) == len(selected), "duplicate writable target")
    # Establish every source and existing readonly target before the first bind.
    # Other readonly views are independently selected by the installer; this
    # stage never creates them and never binds broad parent trees.
    handles = []
    try:
        for key, source in selected:
            target = root / source.relative_to("/")
            directory = key in ("records", "receipts", "dns")
            src = scope.open_path(source, directory=directory)
            handles.append(src)
            dst = scope.open_path(target, directory=directory)
            handles.append(dst)
            scope.verify_inode(selection, key, os.fstat(src))
            scope.verify_inode(selection, key, os.fstat(dst))
            current = rows()
            require("ro" in _fd_mount(dst, current)["options"] and
                    "rw" in _fd_mount(src, current)["options"] and
                    not any((below(m["path"], source) and m["path"] != str(source))
                            or (below(m["path"], target) and m["path"] != str(target))
                            for m in current), "unsafe selected bind ancestry")
        for index, (key, source) in enumerate(selected):
            target = root / source.relative_to("/")
            _bind_writable(handles[2*index], handles[2*index+1], target)
            fd = scope.open_path(target, directory=key in ("records","receipts","dns"))
            try:
                scope.verify_inode(selection, key, os.fstat(fd))
                mounted = _fd_mount(fd, rows())
                require(mounted["path"] == str(target) and
                        {"rw","nosuid","nodev","noexec"} <= mounted["options"]
                        and not mounted["propagation"], "writable mount differs")
            finally:
                os.close(fd)
        writable = [m["path"] for m in rows() if below(m["path"], root)
                    and "rw" in m["options"]]
        require(len(writable) == len(targets) and set(writable) == targets,
                "unexpected writable mount in receiver namespace")
        return tuple(sorted(targets))
    finally:
        for fd in handles:
            os.close(fd)


def restrict_and_exec(rootfd):
    # Trusted OS libc is loaded before chroot. No target ctypes/library
    # resolution occurs while mount/chroot administration is still available.
    libc = ctypes.CDLL(None, use_errno=True)
    last_cap = int(Path("/proc/sys/kernel/cap_last_cap").read_text())
    require(0 <= last_cap <= 63, "unsupported capability range")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    nullfd = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    os.dup2(nullfd, 0)
    os.close(nullfd)
    fds = [int(n) for n in os.listdir("/proc/self/fd") if n.isdecimal()]
    os.fchdir(rootfd)
    os.chroot(".")
    os.chdir("/")
    root = os.stat("/")
    opened = os.fstat(rootfd)
    require((root.st_dev, root.st_ino) == (opened.st_dev, opened.st_ino),
            "chroot does not identify verified root")
    # Drop all bounding, ambient, effective, permitted and inheritable caps.
    for cap in range(last_cap + 1):
        require(libc.prctl(24, cap, 0, 0, 0) == 0, "cannot drop bounding capability")
    require(libc.prctl(47, 4, 0, 0, 0) == 0, "cannot clear ambient capabilities")
    require(libc.prctl(38, 1, 0, 0, 0) == 0, "cannot set no-new-privileges")
    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]
    require(libc.capset(ctypes.byref(Header(0x20080522, 0)),
                       (Data * 2)()) == 0, "cannot clear process capabilities")
    for fd in fds:
        if fd > 2:
            try:
                os.close(fd)
            except OSError:
                pass
    os.execve(PYTHON, [PYTHON, "-I", "-S", "-B", "-c", BOOTSTRAP], ENV)


def main():
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
            and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and len(sys.argv) == 1, "trusted root isolated launcher required")
    selected = approval(read_protected(APPROVAL, 16384, private=True))
    path, _, successor = verifier_selection(selected)
    raw = read_protected(path, 1024 * 1024)
    manifest = read_protected(MANIFEST, 64 * 1024 * 1024)
    require(digest(manifest) == selected["manifest_sha256"], "independent manifest differs")
    if successor:
        reject_successor_diagnostic(manifest)
    private_namespaces()
    fd = open_dir(CAPSULE)
    try:
        before = mount_identity(fd, selected)
        report = verifier(raw, selected, manifest)
        inspect_elf(manifest)
        rootfd = os.open("rootfs", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                         os.O_CLOEXEC, dir_fd=fd)
        try:
            named = open_dir(CAPSULE)
            try:
                require(mount_identity(named, selected) == before ==
                        mount_identity(fd, selected), "verified mount changed")
                require(os.fstat(rootfd).st_dev == os.fstat(fd).st_dev,
                        "candidate root is on another filesystem")
            finally:
                os.close(named)
            require(report["manifest_sha256"] == selected["manifest_sha256"],
                    "verification result lost binding")
            restrict_and_exec(rootfd)
        finally:
            os.close(rootfd)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (Hold, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        # No untrusted strings, paths, or credential material in error output.
        raise SystemExit("receiver runtime launch HOLD") from None
