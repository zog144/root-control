"""Protected shared compilation storage candidate (issue #64).

Not an RPC endpoint. A trusted controller adapter must authorize the selected
generation and workspace, fence Project writers and establish actual finite-job
cleanup and successful terminal evidence. Never advertise the producer capability
from this module alone. The existing isolated backend is unchanged.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import time
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
import fcntl

from zog.box_control.durability import replace_json, synchronize_directory
from .build import authenticated_build_peer
from .systemd import SystemdBackendError

CONTRACT = "zog-shared-compilation-v1"
LIVE_ACTIVATION = False
POLICIES = {"full", "development", "development-final-sha256"}
FACILITIES = {"dev", "proc", "sys", "run", "tmp"}
INFO = "usr/share/info/dir"
REPLACEMENT = "replace-inherited-package-dependencies-v1"


def need(ok, message):
    if not ok:
        raise SystemdBackendError(message)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False).encode()).hexdigest()


def hex_id(value, length=64):
    need(type(value) is str and re.fullmatch("[0-9a-f]{%d}" % length, value),
         "invalid shared identity")


def fields(value, names):
    need(type(value) is dict and set(value) == set(names.split()), "invalid shared fields")


def name(value):
    need(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.-]*", value),
         "invalid package name")
    return value


def relative(value):
    need(type(value) is str and value and "\0" not in value and not value.startswith("/")
         and str(PurePosixPath(value)) == value and value != "."
         and ".." not in PurePosixPath(value).parts, "invalid inventory path")
    return value


def inventory(rows, hashes):
    need(type(rows) is list, "invalid inventory")
    out = {}
    for row in rows:
        need(type(row) is dict, "invalid inventory row")
        kind = row.get("kind")
        extra = {"directory": "", "symlink": " target", "file": " sha256" if hashes else ""}
        need(kind in extra, "invalid inventory kind")
        fields(row, "path mode kind" + extra[kind])
        path = relative(row["path"])
        need(type(row["mode"]) is int and 0 <= row["mode"] <= 0o1777,
             "set-id or invalid inventory mode")
        if kind == "file" and hashes:
            hex_id(row["sha256"])
        if kind == "symlink":
            need(type(row["target"]) is str and row["target"] and "\0" not in row["target"],
                 "invalid symlink target")
        need(path not in out, "duplicate inventory path")
        out[path] = row
    need(list(out) == sorted(out,key=PurePosixPath), "noncanonical inventory order")
    for path in out:
        parent = str(PurePosixPath(path).parent)
        need(parent == "." or out.get(parent, {}).get("kind") == "directory",
             "missing or non-directory inventory parent")
    return out


def projected(rows, full):
    return rows if full else [{k:v for k,v in r.items() if k != "sha256"} for r in rows]


def reserved(row, *, initial=False):
    first = row["path"].split("/")[0]
    if first == "image-build":
        # Initial compiler inventories may carry the empty mount scaffolds.
        # Verify them in snapshot() but omit them; _open creates fresh targets.
        # Package outputs and all other descendants remain forbidden.
        need(initial and row["path"] in ("image-build", "image-build/source", "image-build/output")
             and row["kind"] == "directory",
             "reserved image-build mount path")
        return True
    if first in FACILITIES:
        need(row["kind"] == "directory", "immutable content in reserved facility")
        return True
    return False


def mount_id(fd):
    return int(next(l.split()[1] for l in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
                    if l.startswith("mnt_id:")))


def access(st, peer, bits):
    uid, gid = peer
    mode = (st.st_mode >> (6 if st.st_uid == uid else 3 if st.st_gid == gid else 0)) & 7
    need(mode & bits == bits, "shared input inaccessible to authenticated peer")


def signature(st):
    return [st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def inode(st):
    return [st.st_dev, st.st_ino]


def token(path):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    # Directory timestamps change when child operations complete. Retain identity
    # and mode; file/symlink bytes cannot be changed by an admitted writer.
    return [*inode(st), st.st_mode] + ([] if stat.S_ISDIR(st.st_mode) else
        [st.st_size, st.st_mtime_ns])


@contextmanager
def directory(path, peer):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "invalid input directory")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:]:
            access(os.fstat(fd), peer, 1)
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        access(os.fstat(fd), peer, 5)
        yield fd
    finally:
        os.close(fd)


def unique(items):
    out={}
    for key,value in items:
        need(key not in out,"duplicate shared metadata key")
        out[key]=value
    return out


@contextmanager
def regular(parent, item, expected_mount):
    # Classify an O_PATH descriptor before opening for content; never open
    # a substituted device/FIFO at the caller's path as root.
    anchor=os.open(item,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
    try:
        before=os.fstat(anchor)
        need(stat.S_ISREG(before.st_mode) and mount_id(anchor)==expected_mount,
             "foreign regular input")
        fd=os.open(f"/proc/self/fd/{anchor}",os.O_RDONLY|os.O_CLOEXEC)
        try:
            need(signature(os.fstat(fd))==signature(before) and mount_id(fd)==expected_mount,
                 "regular input descriptor differs")
            yield fd
        finally:os.close(fd)
    finally:os.close(anchor)


def read_json(path, peer, expected_mount):
    with directory(path.parent, peer) as parent:
        with regular(parent,path.name,expected_mount) as fd:
            before = os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and mount_id(fd) == expected_mount
                 and 0 < before.st_size <= 128*1024*1024, "foreign shared metadata")
            access(before, peer, 4)
            with os.fdopen(os.dup(fd), "rb") as stream:
                raw = stream.read(before.st_size+1)
            need(len(raw) == before.st_size and signature(before) == signature(os.fstat(fd))
                 == signature(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                 "shared metadata changed")
            return json.loads(raw,object_pairs_hook=unique)


def immutable_mode(row):
    if row["kind"] == "directory":
        return (row["mode"] & 0o555) | 0o555
    return (row["mode"] & 0o555) | 0o444


def measured_sync(counts, action, argument):
    started=time.monotonic()
    action(argument)
    counts["sync_elapsed_seconds"]+=time.monotonic()-started
    counts["sync_calls"]+=1


def snapshot(source, target, rows, peer, expected_mount, *, full, initial=False):
    """One content read/write per copied regular file; verify full hashes inline.

    Descriptor walk rejects symlink parents, special objects and nested mounts,
    including same-device binds. No hardlinks, xattrs or capabilities imported.
    Metadata policy deliberately cannot detect same-metadata content changes.
    The trusted Project writer fence remains required throughout.
    """
    started=time.monotonic()
    expected = inventory(rows, full)
    seen = set()
    counts = dict(files=0, bytes_read=0, bytes_written=0, hash_bytes=0,
                  sync_elapsed_seconds=0.0,sync_calls=0)
    target.mkdir(mode=0o700)

    def walk(fd, prefix=""):
        before = signature(os.fstat(fd))
        entries = sorted(os.listdir(fd))
        for item in entries:
            rel = prefix + item
            row = expected.get(rel)
            need(row is not None, "unexpected shared input path: "+rel)
            st = os.stat(item, dir_fd=fd, follow_symlinks=False)
            kind = ("directory" if stat.S_ISDIR(st.st_mode) else
                    "file" if stat.S_ISREG(st.st_mode) else
                    "symlink" if stat.S_ISLNK(st.st_mode) else None)
            need(kind == row["kind"] and stat.S_IMODE(st.st_mode) == row["mode"],
                 "shared input metadata differs: "+rel)
            seen.add(rel)
            omit = reserved(row, initial=initial)
            dest = target / rel
            if kind == "symlink":
                # O_PATH preserves the symlink itself and detects file binds.
                child = os.open(item, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                try:
                    need(mount_id(child) == expected_mount and signature(os.fstat(child)) == signature(st),
                         "shared symlink substituted")
                    link = os.readlink(item, dir_fd=fd)
                    need(link == row["target"], "shared symlink changed")
                    if not omit:
                        dest.symlink_to(link)
                finally:
                    os.close(child)
            else:
                @contextmanager
                def open_directory():
                    d=os.open(item,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY|os.O_CLOEXEC,dir_fd=fd)
                    try:yield d
                    finally:os.close(d)
                with (open_directory() if kind=="directory" else regular(fd,item,expected_mount)) as child:
                    need(mount_id(child) == expected_mount and signature(os.fstat(child)) == signature(st),
                         "shared input mount or inode substituted")
                    access(st, peer, 5 if kind == "directory" else 4)
                    if kind == "directory":
                        if not omit:
                            dest.mkdir(mode=0o700)
                        walk(child, rel+"/")
                        if not omit:
                            dest.chmod(immutable_mode(row))
                            measured_sync(counts,synchronize_directory,dest)
                    else:
                        need(not omit, "reserved file")
                        h = hashlib.sha256() if full else None
                        with os.fdopen(os.dup(child), "rb") as inp, dest.open("xb") as out:
                            while chunk := inp.read(1024*1024):
                                out.write(chunk)
                                counts["bytes_read"] += len(chunk)
                                counts["bytes_written"] += len(chunk)
                                if h is not None:
                                    h.update(chunk)
                                    counts["hash_bytes"] += len(chunk)
                            out.flush()
                            os.fchmod(out.fileno(), immutable_mode(row))
                            measured_sync(counts,os.fsync,out.fileno())
                        counts["files"] += 1
                        if h is not None:
                            need(h.hexdigest() == row["sha256"], "shared content hash differs: "+rel)
                    need(signature(os.fstat(child)) == signature(st), "shared input changed during copy")
            need(signature(os.stat(item, dir_fd=fd, follow_symlinks=False)) == signature(st),
                 "shared input name changed")
        need(sorted(os.listdir(fd)) == entries and signature(os.fstat(fd)) == before,
             "shared source directory changed")
    with directory(source, peer) as fd:
        need(mount_id(fd) == expected_mount, "foreign source backing")
        original = inode(os.fstat(fd))
        walk(fd)
        with directory(source, peer) as named:
            need(inode(os.fstat(named)) == original and mount_id(named) == expected_mount,
                 "shared source root changed")
    need(seen == set(expected), "missing shared input path")
    target.chmod(0o555)
    measured_sync(counts,synchronize_directory,target)
    counts["copy_elapsed_seconds"]=time.monotonic()-started
    return counts


def guarded_path(root, rel):
    need(root.is_dir() and not root.is_symlink(),"foreign protected root")
    path = root / relative(rel)
    for p in reversed(path.relative_to(root).parents):
        if p == Path("."):
            continue
        parent = root / p
        need(parent.is_dir() and not parent.is_symlink(), "foreign delta parent")
    return path


def no_mounts(path):
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        point = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1],8)), line.split()[4]))
        need(point != path and path not in point.parents, "mount in protected shared storage")


def compose_info(*texts):
    """Independent implementation of image-build info-menu-union-v1."""
    merged = {}
    for text in texts:
        lines = text.split("\n")
        menus = [i for i,l in enumerate(lines) if l.rstrip() == "* Menu:"]
        need(len(menus) == 1 and "\x1f" in text, "unsupported Info directory header")
        section, entry = None, []
        def flush():
            if not entry:
                return
            m = re.match(r"^\* ([^:]+):\s+(\([^\)]+\)[^.]*\.)", entry[0])
            need(section is not None and m is not None, "unsupported Info directory entry")
            key, value = (section, m[1], m[2]), "\n".join(entry)
            need(key not in merged or merged[key] == value, "conflicting Info entry")
            merged[key] = value
            entry.clear()
        for line in lines[menus[0]+1:]:
            line = line.rstrip()
            if not line:
                flush()
            elif line.startswith("* "):
                flush()
                entry.append(line)
            elif line[0].isspace():
                need(bool(entry), "orphan Info continuation")
                entry.append(line)
            else:
                flush()
                need(not any(ord(c)<32 for c in line), "invalid Info section")
                section = line
        flush()
    out = ["Generated by image-build from recorded package Info indexes.\n\x1f\nFile: dir,  Node: Top\n\n* Menu:\n"]
    for section in sorted({k[0] for k in merged}):
        out.append("\n"+section+"\n")
        out.extend(merged[k]+"\n" for k in sorted(merged) if k[0] == section)
    return "".join(out)


class SharedStore:
    """Source-only internal lifecycle. Trusted adapter callbacks are not RPC data.

    authorize(project, binding, peer) must bind actual selected generation and
    Project fence; workspace_admit must bind original preparation and all
    competing registrations; quiet must check *all* jobs under this root and
    actual service/slice/cgroup absence, with authoritative success for integrate.
    """
    def __init__(self, directory, *, authorize, workspace_admit, quiet, backing_for=None, selection_for=None, terminal_custody=None):
        self.directory = Path(directory)
        self.backing_for = backing_for
        self.selection_for = selection_for
        self.terminal_custody = terminal_custody
        self.authorize, self.workspace_admit, self.quiet = authorize, workspace_admit, quiet
        need(all(callable(x) for x in (authorize, workspace_admit, quiet)),
             "trusted shared adapter required")

    def _private(self, path):
        # Store is controller-owned, not in the caller Project. All ancestors
        # must be root-owned and not writable by other users.
        for p in (path, *path.parents):
            st = p.lstat()
            need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                 "unprotected shared store ancestry")
        need(stat.S_IMODE(path.stat().st_mode) == 0o700, "shared store not private")

    @contextmanager
    def _locked(self, project, rid, *, readonly=False):
        need(os.geteuid()==0 and os.getegid()==0,"privileged shared store required")
        self._private(self.directory)
        # The existing store directory is itself the global creation/absence
        # lock. Read-only inspection never creates a lock or Project area.
        guard=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            fcntl.flock(guard,fcntl.LOCK_EX)
            need(inode(os.fstat(guard))==inode(self.directory.lstat()),"shared store replaced")
            area=self.directory/hashlib.sha256(str(project).encode()).hexdigest()
            if readonly and not area.exists() and not area.is_symlink():
                yield area/rid
                return
            if not readonly:
                area.mkdir(mode=0o700,exist_ok=True)
                synchronize_directory(self.directory)
            self._private(area)
            no_mounts(area)
            path=area/rid
            if path.exists() or path.is_symlink():self._private(path)
            yield path
        finally:os.close(guard)

    @staticmethod
    def _read_record(path, *, barrier=False):
        p=path/"record.json"
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        try:
            before=os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_gid==0
                 and before.st_nlink==1 and stat.S_IMODE(before.st_mode)==0o600,
                 "foreign protected shared record")
            with os.fdopen(os.dup(fd),"rb") as stream:record=json.load(stream,object_pairs_hook=unique)
            need(signature(before)==signature(os.fstat(fd))==signature(p.lstat())
                 and record.get("schema")==1,"shared record changed")
            if barrier:
                os.fsync(fd)
                synchronize_directory(path)
            return record
        finally:os.close(fd)

    def call(self, project_root, request, request_id, *, _peer):
        peer = authenticated_build_peer(_peer)
        hex_id(request_id)
        need(type(request) is dict and digest(request) == request_id, "shared request identity differs")
        rid = request.get("root_id")
        hex_id(rid, 32)
        project = Path(project_root)
        need(project.is_absolute() and project.resolve() == project, "foreign shared Project")
        with directory(project, peer) as fd:
            backing = mount_id(fd)
            project_identity = inode(os.fstat(fd))
        if self.backing_for is not None:
            backing = self.backing_for(project,peer,rid)
        with self._locked(project, rid) as path:
            record_path = path/"record.json"
            if not record_path.exists():
                if request.get("operation")=="release" and request.get("reason")=="abandoned" and self.selection_for is not None:
                    return self._abandon_unpublished(project,path,request,request_id,peer,project_identity)
                need(request.get("operation") == "open" and not path.exists(),
                     "absent or incomplete shared root")
                return self._open(project, path, request, request_id, peer, backing, project_identity)
            record = self._read_record(path,barrier=True)
            need(record["peer"] == list(peer) and record["project_identity"] == project_identity
                 and record["project_root"]==str(project) and record["binding"]["root_id"] == rid, "shared root owner differs")
            need(self.authorize(project, record["binding"], peer) is True, "shared selection not authorized")
            if request_id in record["receipts"]:
                return record["receipts"][request_id]
            op = request.get("operation")
            if record["pending"] is not None:
                # Explicit abandonment of staging-only failure is safe: no
                # root mutation has occurred, and release still proves quiet.
                abandon_stage=(op=="release" and request.get("reason")=="abandoned"
                               and record["pending"]["phase"]=="staging")
                need(record["pending"]["id"] == request_id or abandon_stage, "shared mutation pending")
            if record["state"]=="ready":
                need(token(path/"root")==record["root_token"],"protected root identity changed")
            if op == "release":
                return self._release(path, record, request, request_id)
            need(record["state"] == "ready", "shared root not ready")
            if op == "workspace-open":
                return self._workspace(project, path, record, request, request_id, peer, backing)
            if op == "workspace-release":
                return self._workspace_release(path, record, request, request_id)
            if op == "integrate":
                return self._integrate(project, path, record, request, request_id, peer, backing)
            raise SystemdBackendError("unsupported shared operation")

    def status(self,project_root,request,request_id,*,_peer):
        """Read-only exact operation status; small record barrier, no replay."""
        peer=authenticated_build_peer(_peer)
        hex_id(request_id)
        need(type(request) is dict and digest(request)==request_id,"shared request identity differs")
        rid=request.get("root_id");hex_id(rid,32)
        project=Path(project_root)
        need(project.is_absolute() and project.resolve()==project,"foreign shared Project")
        with directory(project,peer) as fd:project_identity=inode(os.fstat(fd))
        result=dict(request_id=request_id,root_id=rid,state="unresolved",
                    binding=dict(project_root=str(project),uid=peer[0],gid=peer[1]))
        with self._locked(project,rid,readonly=True) as path:
            if not path.exists():
                result["state"]="absent"
                return result
            p=path/"record.json"
            if not p.exists():
                if request.get("operation")=="release" and request.get("reason")=="abandoned" and self.selection_for is not None:
                    self._unpublished(path)
                    result["state"]="pending"
                return result
            record=self._read_record(path,barrier=True)
            need(record["peer"]==list(peer) and record["project_identity"]==project_identity
                 and record["project_root"]==str(project) and record["binding"]["root_id"]==rid,
                 "shared root owner differs")
            need(self.authorize(project,record["binding"],peer) is True,"shared selection not authorized")
            if request_id in record["receipts"]:
                # Receipt is historical, not current root execution admission.
                return record["receipts"][request_id]
            if record["pending"] and record["pending"]["id"]==request_id:
                result["state"]="pending"  # exact lifecycle retry supported
            elif (record["state"]=="opening" and record["pending"] is None
                  and request.get("operation")=="release" and request.get("reason")=="abandoned"):
                result["state"]="pending"
            elif (record["state"] in ("ready","released") and record["pending"] is None
                  and not (record["state"]=="released" and request.get("operation")=="open")
                  and not list(path.glob("record.json.*.pending"))):
                result["state"]="absent"
            # Interrupted initial import stays unresolved; never recopy.
            return result

    def root_status(self,project_root,root_id,*,_peer):
        """Separate root/telemetry view: not an operation receipt or prune grant."""
        peer=authenticated_build_peer(_peer);hex_id(root_id,32)
        project=Path(project_root)
        need(project.is_absolute() and project.resolve()==project,"foreign shared Project")
        with directory(project,peer) as fd:project_identity=inode(os.fstat(fd))
        out=dict(root_id=root_id,state="unresolved",footprint_absent=False)
        with self._locked(project,root_id,readonly=True) as path:
            if not path.exists():
                if self.selection_for is not None:self.selection_for(project,peer,root_id)
                # Storage-only absence is not a daemon-wide job/prune proof.
                out.update(state="absent",footprint_absent=False)
                return out
            p=path/"record.json"
            if not p.exists():
                if self.selection_for is not None:self.selection_for(project,peer,root_id)
                return out
            record=self._read_record(path,barrier=True)
            need(record["peer"]==list(peer) and record["project_identity"]==project_identity
                 and record["project_root"]==str(project) and record["binding"]["root_id"]==root_id,
                 "shared root owner differs")
            if record["state"]=="released":
                self._terminal_release(project,path,record)
                if self.terminal_custody is not None:
                    need(self.terminal_custody(project,record,peer) is True,"historical shared custody unproven")
                else:
                    need(self.authorize(project,record["binding"],peer) is True,"shared selection not authorized")
            else:
                need(self.authorize(project,record["binding"],peer) is True,"shared selection not authorized")
            out.update(state=record["state"],pending=record["pending"]["id"] if record["pending"] else None,
                prefix=record["prefix"],import_io=record["io"],integrations=record["integrations"])
            if record["state"]=="released":
                need(self.quiet(record["binding"],record["workspace"],False) is True,
                     "historical shared cleanup unproven")
                out["footprint_absent"]=True
            return out

    @staticmethod
    def _save(path, record):
        replace_json(path/"record.json", record)

    @staticmethod
    def _value(record,key,state):
        return dict(request_id=key,root_id=record["binding"]["root_id"],state=state,
                    binding=dict(project_root=record["project_root"],uid=record["peer"][0],gid=record["peer"][1]))

    def _receipt(self, path, record, key, state):
        receipt = self._value(record,key,state)
        record["receipts"][key] = receipt
        record["pending"] = None
        self._save(path, record)
        return receipt

    @staticmethod
    def _opening_binding(project, request):
        fields(request, "operation contract pipeline_id attempt_id root_id compiler_generation compiler_root compiler_manifest_identity integrity_policy package_order")
        need(request["operation"]=="open" and request["contract"] == CONTRACT and request["integrity_policy"] in POLICIES,
             "unsupported shared contract/policy")
        hex_id(request["pipeline_id"],32)
        need(type(request["attempt_id"]) is str and re.fullmatch(r"image-[0-9a-f]{32}",request["attempt_id"]),
             "invalid shared attempt")
        need(request["root_id"] == digest(dict(pipeline=request["pipeline_id"],attempt=request["attempt_id"],
                                               contract=CONTRACT))[:32], "foreign shared root identity")
        order = request["package_order"]
        need(type(order) is list and order and all(name(n) for n in order)
             and len(order)==len(set(order)), "invalid package order")
        generation = request["compiler_generation"]
        hex_id(generation)
        hex_id(request["compiler_manifest_identity"])
        source = project/"state/image-build/generations"/generation/"root"
        need(request["compiler_root"] == str(source), "compiler is not exact Project generation")

    def _terminal_release(self,project,path,record):
        """Verify the durable release, never infer it from a missing grant."""
        binding=record["binding"]
        self._opening_binding(project,binding)
        need(record["state"]=="released" and record["pending"] is None,
             "historical release unresolved")
        no_mounts(path)
        need(all(token(path/n) is None for n in ("root","delta")),
             "historical execution tree retained")
        receipts=record["receipts"]
        prefix=record["prefix"]
        integrations=record["integrations"]
        need(type(prefix) is list and type(integrations) is list and len(prefix)==len(integrations)
             and [i["package"] for i in prefix]==binding["package_order"][:len(prefix)],
             "historical integration prefix differs")
        for item,event in zip(prefix,integrations):
            fields(item,"package result integration")
            hex_id(item["result"]);hex_id(event["request_id"])
            receipt=self._value(record,event["request_id"],"integrated")
            need(event["package"]==item["package"] and receipts.get(event["request_id"])==receipt
                 and item["integration"]==digest(receipt),"historical integration receipt differs")
        w=record["workspace"]
        if w is not None:
            req=w["request"]
            fields(req,"operation root_id package source output preparation_identity prefix")
            package=project/"state/image-build/attempts"/binding["attempt_id"]/"packages"/req["package"]
            need(req["operation"]=="workspace-open" and req["root_id"]==binding["root_id"]
                 and len(prefix)<len(binding["package_order"])
                 and req["package"]==binding["package_order"][len(prefix)] and req["prefix"]==prefix
                 and req["source"]==str(package/"source") and req["output"]==str(package/"output")
                 and w["id"]==digest(req),"historical workspace binding differs")
            key=digest(dict(operation="workspace-release",root_id=binding["root_id"],
                            package=req["package"],workspace_request=w["id"]))
            receipt=self._value(record,key,"released")
            need(w["released"]==digest(receipt) and receipts.get(key)==receipt
                 and receipts.get(w["id"])==self._value(record,w["id"],"ready"),
                 "historical workspace release missing")
        opened=digest(binding)
        if record["io"] is not None or prefix or w is not None:
            need(receipts.get(opened)==self._value(record,opened,"ready"),
                 "historical opening receipt missing")
        else:
            need(opened not in receipts,"contradictory opening receipt")
        base=dict(operation="release",root_id=binding["root_id"])
        candidates=[dict(base,reason="abandoned"),dict(base,reason="complete",prefix=prefix)]
        matches=[req for req in candidates if receipts.get(digest(req))==
                 self._value(record,digest(req),"released")]
        need(len(matches)==1 and sum(digest(req) in receipts for req in candidates)==1,
             "exact durable release receipt missing or contradictory")
        if matches[0]["reason"]=="complete":
            need(w is None and [i["package"] for i in prefix]==binding["package_order"],
                 "historical completed release prefix differs")

    def _open(self, project, path, request, key, peer, backing, project_identity):
        self._opening_binding(project,request)
        generation=request["compiler_generation"]
        source=Path(request["compiler_root"])
        need(not path.is_relative_to(project) and not project.is_relative_to(path),
             "shared store overlaps Project")
        need(self.authorize(project, request, peer) is True, "shared selection not authorized")
        manifest = read_json(source.parent/"manifest.json",peer,backing)
        need(manifest["schema"] == 2 and manifest["generation"] == generation
             and manifest["kind"]==manifest["inputs"]["kind"]
             and digest(manifest["inputs"]) == generation
             and digest(manifest) == request["compiler_manifest_identity"],
             "compiler manifest identity differs")
        if manifest["kind"]=="toolchain":
            need(manifest.get("stage")==manifest["inputs"].get("stage") and manifest.get("stage") in (1,2)
                 and manifest.get("self_hosted") is (manifest["stage"]==2),"compiler stage differs")
        recorded = manifest["inputs"].get("integrity_policy","full")
        full = request["integrity_policy"] == "full"
        need(recorded in POLICIES and (not full or recorded == "full"),
             "full import cannot use development compiler")
        inventory(manifest["outputs"], recorded != "development")
        rows = projected(manifest["outputs"],full)
        logical = {p:r for p,r in inventory(rows,full).items() if not reserved(r,initial=True)}
        packages = manifest.get("packages",{})
        need(type(packages) is dict,"invalid compiler package map")
        for package, item in packages.items():
            name(package)
            need(item["identity"] == digest(dict(inputs=item["inputs"],outputs=item["outputs"])),
                 "invalid inherited package identity")
            inventory(projected(item["outputs"],full),full)
        path.mkdir(mode=0o700)
        synchronize_directory(path.parent)
        record = dict(schema=1,binding=request,peer=list(peer),project_root=str(project),project_identity=project_identity,
                      state="opening",pending=None,receipts={},prefix=[],workspace=None,
                      base=logical,rows=logical,packages=packages,base_packages=packages,
                      tokens={},io=None,integrations=[])
        self._save(path,record)
        record["io"] = snapshot(source,path/"root",rows,peer,backing,full=full,initial=True)
        record["io"]["completed_full_imports"]=1
        need(read_json(source.parent/"manifest.json",peer,backing) == manifest,
             "compiler manifest changed during import")
        root = path/"root"
        for rel in ("image-build","image-build/source","image-build/output","tmp","run",
                    "run/zog-journal","proc","sys","dev"):
            p=root/rel
            p.mkdir(mode=0o555)
            p.chmod(0o555)
            synchronize_directory(p)
            synchronize_directory(p.parent)
        record["root_token"]=token(root)
        record["tokens"]={rel:token(root/rel) for rel in logical}
        record["state"]="ready"
        return self._receipt(path,record,key,"ready")

    def _unpublished(self,path):
        # Before record.json publication the importer cannot create root or
        # jobs. Only empty directory / exact replace_json temporary names
        # are eligible; never remove unknown storage or mount substitutions.
        if not path.exists():return
        no_mounts(path)
        self._private(path)
        for p in path.iterdir():
            st=p.lstat()
            need(re.fullmatch(r"record\.json\.[A-Za-z0-9_-]+\.pending",p.name)
                 and stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0
                 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,
                 "unrecognized unpublished shared root footprint")

    def _abandon_unpublished(self,project,path,request,key,peer,project_identity):
        fields(request,"operation root_id reason")
        self._unpublished(path)
        binding=self.selection_for(project,peer,request["root_id"])
        need(binding["root_id"]==request["root_id"] and self.authorize(project,binding,peer) is True,
             "shared abandonment not authorized")
        need(self.quiet(binding,None,False) is True,"shared root cleanup unproven")
        if not path.exists():
            path.mkdir(mode=0o700)
            synchronize_directory(path.parent)
        # Retain any interrupted metadata temporary as history; it cannot
        # authorize a job or start an import. No compiler content is opened.
        record=dict(schema=1,binding=binding,peer=list(peer),project_root=str(project),
                    project_identity=project_identity,state="opening",pending=None,
                    receipts={},prefix=[],workspace=None,base={},rows={},packages={},
                    base_packages={},tokens={},io=None,integrations=[])
        self._save(path,record)
        return self._release(path,record,request,key)

    def _next(self, record, req):
        idx=len(record["prefix"])
        need(idx<len(record["binding"]["package_order"]) and
             req.get("package")==record["binding"]["package_order"][idx]
             and req.get("prefix")==record["prefix"], "stale shared integration prefix")

    def _workspace(self, project, path, record, req, key, peer, backing):
        fields(req,"operation root_id package source output preparation_identity prefix")
        self._next(record,req)
        need(record["workspace"] is None,"shared workspace already bound")
        package=project/"state/image-build/attempts"/record["binding"]["attempt_id"]/"packages"/req["package"]
        need(req["source"]==str(package/"source") and req["output"]==str(package/"output"),
             "foreign package workspace path")
        prep=read_json(package/"prepared.json",peer,backing)
        expected=dict(root_id=req["root_id"],compiler_generation=record["binding"]["compiler_generation"],
                      compiler_manifest_identity=record["binding"]["compiler_manifest_identity"],prefix=record["prefix"])
        need(digest(prep)==req["preparation_identity"] and prep["shared_root"]==expected
             and prep["inputs"]["shared_prefix"]==record["prefix"]
             and prep["inputs"]["toolchain"]==expected["compiler_generation"]
             and prep["inputs"].get("integrity_policy","full")==record["binding"]["integrity_policy"]
             and prep["inputs"]["compilation_environment"]=="shared", "shared preparation differs")
        ids={}
        for label in ("source","output"):
            no_mounts(Path(req[label]))
            with directory(Path(req[label]),peer) as fd:
                need(mount_id(fd)==backing,"foreign workspace backing")
                access(os.fstat(fd),peer,7)
                ids[label]=inode(os.fstat(fd))
        need(ids["source"]!=ids["output"],"overlapping workspace identity")
        need(self.workspace_admit(project,record["binding"],req,peer) is True,
             "workspace overlap or admission unresolved")
        record["workspace"]=dict(request=req,id=key,inputs=prep["inputs"],identities=ids,released=None)
        return self._receipt(path,record,key,"ready")

    def _workspace_release(self,path,record,req,key):
        fields(req,"operation root_id package workspace_request")
        w=record["workspace"]
        need(w is not None and w["released"] is None and req["package"]==w["request"]["package"]
             and req["workspace_request"]==w["id"],"foreign workspace release")
        need(self.quiet(record["binding"],w,False) is True,"shared job cleanup unproven")
        w["released"]=digest(self._value(record,key,"released"))
        return self._receipt(path,record,key,"released")

    def _integrate(self,project,path,record,req,key,peer,backing):
        fields(req,"operation root_id package index prefix output result_identity output_inventory replacement workspace_release")
        self._next(record,req)
        need(type(req["index"]) is int and req["index"]==len(record["prefix"]),"invalid integration index")
        w=record["workspace"]
        need(w is not None and w["released"] is not None and req["workspace_release"]==w["released"]
             and req["package"]==w["request"]["package"] and req["output"]==w["request"]["output"],
             "integration requires original released workspace")
        need(self.quiet(record["binding"],w,True) is True,"successful terminal job evidence absent")
        pending=record["pending"]
        if pending is None:
            record["pending"]=dict(id=key,phase="staging",started_at=time.time())
            self._save(path,record)
        output=Path(req["output"])
        with directory(output,peer) as fd:
            need(inode(os.fstat(fd))==w["identities"]["output"] and mount_id(fd)==backing,
                 "released output identity changed")
        result=read_json(output.parent/"result.json",peer,backing)
        need(result["inputs"]==w["inputs"] and result["outputs"]==req["output_inventory"]
             and result["identity"]==req["result_identity"]==digest(dict(inputs=w["inputs"],outputs=result["outputs"])),
             "package result identity differs")
        if record["pending"]["phase"]=="staging":
            self._stage(path,record,req,peer,backing)
        pending=record["pending"]
        need(pending["phase"]=="applying","unknown shared delta phase")
        # All old/new names and stage identities are durable before first mutation.
        # Roll forward only this exact request. No output reread or new full copy.
        applied=self._apply(path,pending)
        record["rows"]=pending["rows"]
        record["tokens"]=pending["tokens"]
        record["packages"]=pending["packages"]
        record["integrations"].append(dict(request_id=key,package=req["package"],io=dict(pending["delta_io"],
            elapsed_seconds=max(0,time.time()-pending["started_at"]),
            completed_path_barriers=2*len(pending["operations"]),
            apply_sync_elapsed_seconds=applied["sync_elapsed_seconds"],
            apply_sync_calls=applied["sync_calls"])))
        record["prefix"].append(dict(package=req["package"],result=req["result_identity"],
            integration=digest(self._value(record,key,"integrated"))))
        record["workspace"]=None
        receipt=self._receipt(path,record,key,"integrated")
        # Retain completed delta staging until next integration/release. A lost
        # response can return receipt without touching the root or output.
        return receipt

    def _stage(self,path,record,req,peer,backing):
        full=record["binding"]["integrity_policy"]=="full"
        rows=dict(record["rows"]); tokens=dict(record["tokens"]); packages=dict(record["packages"])
        base=record["base"]; inherited=record["base_packages"].get(req["package"])
        plan=({"policy":REPLACEMENT,"packages":{req["package"]:inherited["identity"]}}
              if inherited else {})
        need(req["replacement"]==plan,"inherited replacement intent differs")
        output=inventory(req["output_inventory"],full)
        output={p:r for p,r in output.items() if not reserved(r)}
        root=path/"root"; stage=path/"delta"
        if stage.exists():
            shutil.rmtree(stage)
            synchronize_directory(path)
        stage.mkdir(mode=0o700)
        counts=snapshot(Path(req["output"]),stage/"output",req["output_inventory"],peer,backing,full=full)
        counts.update(info_bytes_read=0,info_bytes_written=0,removed_regular_bytes=0,
                      replaced_info_bytes=0)
        operations=[]
        def remove(rel):
            previous=tokens.pop(rel)
            if stat.S_ISREG(previous[2]):counts["removed_regular_bytes"]+=previous[3]
            operations.append(dict(path=rel,old=previous,new=None,slot=None))
            rows.pop(rel)
        if inherited:
            owners={}
            for package,item in packages.items():
                for r in item["outputs"]:
                    owners.setdefault(r["path"],set()).add(package)
            old=inventory(projected(inherited["outputs"],full),full)
            dirs=[]
            for rel,row in old.items():
                if reserved(row):
                    continue
                if row["kind"]=="directory":
                    need(rows.get(rel,{}).get("kind")=="directory","inherited directory changed")
                    if owners[rel]=={req["package"]}:
                        dirs.append(rel)
                else:
                    need(owners[rel]=={req["package"]} and base.get(rel)==row and rows.get(rel)==row,
                         "inherited file shared, composed or changed")
                    remove(rel)
            for rel in sorted(dirs,key=lambda p:(-p.count("/"),p)):
                if not any(p.startswith(rel+"/") for p in rows):
                    remove(rel)
        for rel,row in output.items():
            old=rows.get(rel)
            if old and old["kind"]==row["kind"]=="directory":
                continue
            need(not old or rel==INFO and old["kind"]==row["kind"]=="file",
                 "strict shared output ownership conflict: "+rel)
            parent=str(PurePosixPath(rel).parent)
            need(parent=="." or rows.get(parent,{}).get("kind")=="directory",
                 "delta parent not a directory")
            slot=str(len(operations))
            dest=stage/slot
            source=stage/"output"/rel
            if row["kind"]=="directory":
                dest.mkdir(mode=immutable_mode(row))
                dest.chmod(immutable_mode(row))
                measured_sync(counts,synchronize_directory,dest)
            elif rel==INFO:
                need(row["kind"]=="file","Info directory not a regular file")
                previous=[]
                if old:
                    target=guarded_path(root,rel)
                    need(token(target)==tokens[rel],"old Info index changed")
                    previous=[target.read_text()]
                    counts["info_bytes_read"]+=target.stat().st_size
                    counts["replaced_info_bytes"]+=target.stat().st_size
                counts["info_bytes_read"]+=source.stat().st_size
                combined=compose_info(*previous,source.read_text()).encode()
                counts["info_bytes_written"]+=len(combined)
                with dest.open("xb") as stream:
                    stream.write(combined);stream.flush()
                    os.fchmod(stream.fileno(),0o444);measured_sync(counts,os.fsync,stream.fileno())
                row=dict(path=rel,kind="file",mode=0o644)
                if full:row["sha256"]=hashlib.sha256(combined).hexdigest()
            else:
                os.rename(source,dest)
                measured_sync(counts,synchronize_directory,source.parent)
            new=token(dest)
            operations.append(dict(path=rel,old=tokens.get(rel),new=new,slot=slot))
            rows[rel]=row;tokens[rel]=new
        # Complete preflight before mutating protected root. Repeated paths are
        # allowed only for planned inherited removal followed by addition.
        simulated=dict(record["tokens"])
        touched=set()
        for op in operations:
            rel=op["path"]
            if rel in record["tokens"] and simulated.get(rel)==record["tokens"][rel]:
                need(token(guarded_path(root,rel))==op["old"],"protected delta predecessor changed")
            if rel not in touched and rel not in record["tokens"]:
                # Only check actual names whose original ancestors exist.
                parent=str(PurePosixPath(rel).parent)
                if parent=="." or parent in record["tokens"] and record["rows"][parent]["kind"]=="directory":
                    need(token(guarded_path(root,rel)) is None,"unrecorded destination collision")
            touched.add(rel)
            need(simulated.get(rel)==op["old"],"inconsistent delta plan")
            if op["new"] is None:simulated.pop(rel)
            else:simulated[rel]=op["new"]
        measured_sync(counts,synchronize_directory,stage)
        measured_sync(counts,synchronize_directory,path)
        packages[req["package"]]=dict(identity=req["result_identity"],outputs=req["output_inventory"])
        record["pending"].update(phase="applying",operations=operations,rows=rows,tokens=tokens,
                                 packages=packages,delta_io=counts,stage_token=token(stage))
        self._save(path,record)

    def _apply(self,path,pending):
        root=path/"root";stage=path/"delta"
        need(token(stage)==pending["stage_token"],"delta staging identity changed")
        # Small separate cursor, not a full inventory rewrite for every file.
        # The plan is frozen by the durable applying record. A missing cursor
        # means no mutation began, or the first operation needs reconciliation.
        cursor=stage/"cursor.json"
        plan_id=digest(pending)
        if cursor.exists():
            progress=json.loads(cursor.read_text())
            fields(progress,"plan next sync_elapsed_seconds sync_calls")
            need(progress["plan"]==plan_id and type(progress["next"]) is int
                 and 0<=progress["next"]<=len(pending["operations"])
                 and type(progress["sync_calls"]) is int and progress["sync_calls"]==2*progress["next"]
                 and type(progress["sync_elapsed_seconds"]) in (int,float)
                 and 0<=progress["sync_elapsed_seconds"]<10**12,"foreign delta cursor")
            with cursor.open("rb") as stream:os.fsync(stream.fileno())
            synchronize_directory(stage)
            start=progress["next"]
        else:
            start=0
            progress=dict(plan=plan_id,next=0,sync_elapsed_seconds=0.0,sync_calls=0)
            replace_json(cursor,progress)
        for i in range(start,len(pending["operations"])):
            op=pending["operations"][i]
            target=guarded_path(root,op["path"])
            old,new=op["old"],op["new"]
            actual=token(target)
            if actual==old and actual!=new:
                if new is None:
                    if stat.S_ISDIR(actual[2]):target.rmdir()
                    else:target.unlink()
                else:
                    source=stage/op["slot"]
                    need(token(source)==new,"staged delta inode differs")
                    os.replace(source,target)
            else:
                need(actual==new,"unexpected partial delta state")
                if new is not None:
                    need(token(stage/op["slot"]) is None,"ambiguous staged delta")
            need(token(target)==new,"delta readback differs")
            measured_sync(progress,synchronize_directory,target.parent)
            measured_sync(progress,synchronize_directory,stage)
            progress["next"]=i+1
            replace_json(cursor,progress)
        return progress

    def _release(self,path,record,req,key):
        reason=req.get("reason")
        fields(req,"operation root_id reason prefix" if reason=="complete" else "operation root_id reason")
        need(reason in ("complete","abandoned"),"invalid release reason")
        need(record["state"] in ("opening","ready","releasing"),"shared root already released")
        if reason=="complete":
            need(req["prefix"]==record["prefix"] and [r["package"] for r in record["prefix"]]
                 ==record["binding"]["package_order"] and record["workspace"] is None,
                 "shared integration incomplete")
        w=record["workspace"]
        need(w is None or w["released"] is not None,"workspace not released")
        need(self.quiet(record["binding"],w,False) is True,"shared root cleanup unproven")
        record["state"]="releasing"
        record["pending"]=dict(id=key,phase="releasing")
        self._save(path,record)
        for name in ("root","delta"):
            target=path/name
            if target.exists() or target.is_symlink():
                need(not target.is_symlink(),"foreign protected shared root")
                shutil.rmtree(target)
        synchronize_directory(path)
        record["state"]="released"
        return self._receipt(path,record,key,"released")
