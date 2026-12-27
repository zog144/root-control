"""Gated privileged shared finite execution using the existing BuildBackend.

The owner independently installs a protected per-pipeline selection. This is
not a mechanism for callers to grant themselves a root service. The daemon
constructor and protected deployment configuration select this backend.
Capabilities remain refused without explicit owner-selected activation.
"""
import ctypes
import fcntl
import hashlib
import json
import os
import re
from contextlib import contextmanager
from pathlib import Path
import stat
import time

from zog.box_control.durability import replace_json, synchronize_directory
from .build import (BuildBackend, INHERITED_BUILD_SCHEMA, authenticated_build_peer,
                    canonical_request)
from .shared_compilation import (CONTRACT, SharedStore, directory, digest, fields,
    access, hex_id, inode, mount_id, need, no_mounts, read_json, token)
from .journal_barrier import boot_id
from .systemd import SystemdBackendError

CAPABILITY_COMPLETE = False
LIFECYCLE = {"shared_compilation_call","shared_compilation_status",
             "shared_compilation_root_status","shared_compilation_capabilities"}
JOBS = {"shared_build_"+op for op in ("prepare","start","observe","cleanup","cancel")}
READS = {"ping","systemd_version","systemd_observe","application_logs","build_job_logs",
         "application_processes","build_job_processes","application_runtime_mounts",
         "application_runtime_credentials","build_registration_status","issuer_observe",
         "issuer_inspect_result","execution_identity_resolve","workspace_verify"}

def project_of(binding):
    return Path(binding["compiler_root"]).parents[4]

def backing_identity(path,peer):
    with directory(path,peer) as fd:
        mid=mount_id(fd)
        row=next((l.split() for l in Path("/proc/self/mountinfo").read_text().splitlines()
                  if l.split()[0]==str(mid)),None)
        need(row is not None,"selected backing missing")
        sep=row.index("-")
        return dict(inode=inode(os.fstat(fd)),mount_id=mid,major_minor=row[2],
                    root=row[3],source=row[sep+2],fstype=row[sep+1],boot_id=boot_id())

def io_sample(systemd,unit,group):
    """Capture actual cgroup v2 and manager counters; missing is not zero."""
    out=dict(cgroup=group,devices=None,manager_read_bytes=None,manager_write_bytes=None)
    if group:
        p=Path("/sys/fs/cgroup")/group.lstrip("/")
        need(p.resolve()==p and p.is_relative_to("/sys/fs/cgroup") and p.name==unit,
             "foreign job cgroup")
        try:
            raw=(p/"io.stat").read_text()
        except (FileNotFoundError,PermissionError,OSError):
            pass
        else:
            devices={}
            for line in raw.splitlines():
                device,*columns=line.split()
                need(device not in devices and ":" in device,"invalid cgroup I/O row")
                values={}
                for column in columns:
                    k,v=column.split("=",1)
                    need(k not in values and v.isdecimal(),"invalid cgroup I/O counter")
                    values[k]=int(v)
                devices[device]=values
            out["devices"]=devices
    obj=systemd._get_unit_path(unit)
    if obj is not None:
        interface="org.freedesktop.systemd1."+("Slice" if unit.endswith(".slice") else "Service")
        for prop,key in (("IOReadBytes","manager_read_bytes"),("IOWriteBytes","manager_write_bytes")):
            value=systemd._get_property(obj,interface,prop,optional=True)
            if type(value) is int and 0<=value<2**64-1:
                out[key]=value
    out["sampled_at"]=time.time()
    return out


class SharedFiniteBackend(BuildBackend):
    """Reuse PID1 execution, not isolated import/registration/release."""
    def __init__(self,systemd,path,record,workspace,journal_barrier,bind_paths=None):
        super().__init__(systemd,directory=path.parent,journal_barrier=journal_barrier)
        self.path,self.record,self.workspace=path,record,workspace
        self.bind_paths=bind_paths

    def load(self,project_root,resource_id):
        need(str(project_root)==self.record["project_root"] and
             resource_id==self.record["binding"]["root_id"],"foreign shared finite root")
        req=self.bind_paths or self.workspace["request"]
        return self.path,dict(schema=INHERITED_BUILD_SCHEMA,
            execution_identity=dict(zip(("uid","gid"),self.record["peer"])),
            intent=dict(source_directory=req["source"],output_directory=req["output"]))

    def additional_start_properties(self):
        return {"IOAccounting":("b",True)}

    def start_job_slice(self,project_root,slice_name):
        self.systemd.start_slice(project_root=project_root,slice_name=slice_name,
                                 description="Zog shared finite job",io_accounting=True)

    def register(self,**kwargs):
        raise SystemdBackendError("shared finite backend cannot import")
    def release(self,**kwargs):
        raise SystemdBackendError("shared finite backend cannot release root")
    def forget(self,**kwargs):
        raise SystemdBackendError("shared finite backend cannot forget root")


class SharedExecution:
    def __init__(self,systemd,store,approvals,ordinary,*,journal_barrier=None,mode=None):
        self.systemd,self.ordinary=systemd,ordinary
        self.approvals=Path(approvals)
        # Exact archived grant bytes, outside the live approval namespace.
        self.retired_approvals=self.approvals.with_name(self.approvals.name+"-retired")
        self.journal_barrier=journal_barrier
        need(mode in (None,"recovery","enabled"),"invalid shared execution mode")
        self.mode=mode
        self.store=SharedStore(store,authorize=self.authorize,workspace_admit=self.workspace_admit,
                               quiet=self.quiet,backing_for=self.backing_for,
                               selection_for=lambda p,peer,rid:self.grant(p,peer,rid)["selection"],
                               terminal_custody=self.terminal_custody)
        self.store._private(self.approvals)
        self.store._private(self.store.directory)

    @staticmethod
    def is_shared(op):
        return op in LIFECYCLE|JOBS

    @staticmethod
    def _grant_name(project,root_id):
        hex_id(root_id,32)
        return hashlib.sha256(str(project).encode()).hexdigest()+"-"+root_id+".json"

    def _protected_metadata(self,p):
        # These files are kept beneath a controller-protected private root.
        for parent in (p.parent,*p.parent.parents):
            st=parent.lstat()
            need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
                 "unprotected shared metadata ancestry")
        st=p.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==0o600,"unprotected shared metadata")
        with directory(p.parent,(0,0)) as fd:mid=mount_id(fd)
        return read_json(p,(0,0),mid)

    def _read_grant(self,parent,project,peer,root_id):
        self.store._private(parent)
        g=self._protected_metadata(parent/self._grant_name(project,root_id))
        fields(g,"schema project peer selection project_backing state_backing generation_inode")
        need(g["schema"]=="zog-shared-execution-selection-v1" and g["project"]==str(project)
             and g["peer"]==list(peer) and g["selection"]["root_id"]==root_id,
             "foreign shared execution grant")
        return g

    def grant(self,project,peer,root_id):
        # The only execution-authorizing lookup remains the live directory.
        g=self._read_grant(self.approvals,project,peer,root_id)
        need(g["project_backing"]==backing_identity(project,peer) and
             g["state_backing"]==backing_identity(project/"state",peer),
             "approved Project or STATE backing changed")
        return g

    def terminal_custody(self,project,record,peer):
        """Read original protected grant as history, never as execution authority."""
        binding=record["binding"]
        name=self._grant_name(project,binding["root_id"])
        live=self.approvals/name
        archive=self.retired_approvals
        old=archive/name
        if token(archive) is not None:
            self.store._private(archive)
            need(archive.stat().st_gid==0,"foreign retired approval group")
            no_mounts(archive)
        present=[p for p in (live,old) if token(p) is not None]
        need(len(present)==1,"missing or ambiguous historical shared grant")
        g=self._read_grant(present[0].parent,project,peer,binding["root_id"])
        need(g["selection"]==binding,"historical opening binding differs")
        current=[backing_identity(project,peer),backing_identity(project/"state",peer)]
        history=[g["project_backing"],g["state_backing"]]
        for former,now in zip(history,current):
            fields(former,"inode mount_id major_minor root source fstype boot_id")
            hex_id(former["boot_id"],32)
            need(type(former["mount_id"]) is int and former["mount_id"]>0
                 and all(former[k]==now[k] for k in ("inode","major_minor","root","source","fstype"))
                 and (former["boot_id"]!=now["boot_id"] or former["mount_id"]==now["mount_id"]),
                 "historical Project or STATE backing differs")
        need(history[0]["boot_id"]==history[1]["boot_id"] and
             current[0]["boot_id"]==current[1]["boot_id"],"inconsistent backing boot evidence")
        source=Path(binding["compiler_root"])
        with directory(source,peer) as fd:
            need(inode(os.fstat(fd))==g["generation_inode"] and
                 mount_id(fd)==current[1]["mount_id"],"historical compiler backing differs")
        manifest=read_json(source.parent/"manifest.json",peer,current[1]["mount_id"])
        need(manifest["schema"]==2 and manifest["generation"]==binding["compiler_generation"]
             and digest(manifest["inputs"])==binding["compiler_generation"]
             and digest(manifest)==binding["compiler_manifest_identity"],"historical compiler manifest differs")
        self._terminal_jobs(project,record,peer)
        return True

    def _terminal_jobs(self,project,record,peer):
        binding=record["binding"]
        successful=set()
        path=self._area(project)/binding["root_id"]
        for folder in ("shared-jobs","jobs"):
            parent=path/folder
            if token(parent) is None:continue
            st=parent.lstat()
            need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
                 "foreign historical job directory")
            for p in parent.iterdir():
                need(re.fullmatch(r"[0-9a-f]{32}\.json",p.name),"unrecognized historical job footprint")
                info=self._protected_metadata(p)
                need(info["job_id"]==p.stem,"historical job identity differs")
                if folder=="jobs":
                    need(info["execution_identity"]==dict(uid=peer[0],gid=peer[1])
                         and info["request"]["build_root_id"]==binding["root_id"]
                         and all(info[k]==v for k,v in self._job_names(project,p.stem).items()),
                         "historical job systemd identity differs")
                    need(self._side(path,p.stem).is_file(),"unbound historical job")
                    continue
                key=info["workspace_request"];hex_id(key)
                rid=info["request_id"]
                need(info["root_id"]==binding["root_id"] and info["peer"]==list(peer)
                     and info["workspace_id"]==key[:32] and type(rid) is str
                     and re.fullmatch(r"r1-[0-9a-f]+-[0-9a-f]{32}-[0-9a-f]{64}",rid)
                     and hashlib.sha256(rid.encode()).hexdigest()[:32]==p.stem
                     and record["receipts"].get(key)==self.store._value(record,key,"ready")
                     and record["receipts"].get(digest(binding))==self.store._value(record,digest(binding),"ready")
                     and type(info.get("terminal")) is dict and type(info["terminal"].get("success")) is bool,
                     "historical job binding differs")
                paths=info["workspace_paths"];fields(paths,"source output")
                matches=[package for package in binding["package_order"]
                         if paths=={k:str(project/"state/image-build/attempts"/binding["attempt_id"]/
                         "packages"/package/k) for k in ("source","output")}]
                need(len(matches)==1,"foreign historical job workspace")
                self._cleaned_job(project,path,info)
                if info["terminal"]["success"] is True:successful.add(matches[0])
        need(all(item["package"] in successful for item in record["prefix"]),
             "historical integrated package lacks terminal job evidence")

    def backing_for(self,project,peer,root_id):
        return self.grant(project,peer,root_id)["state_backing"]["mount_id"]

    def authorize(self,project,binding,peer):
        g=self.grant(project,peer,binding["root_id"])
        need(g["selection"]==binding,"shared execution selection differs")
        return True

    def verify_generation(self,project,binding,peer):
        g=self.grant(project,peer,binding["root_id"])
        need(g["selection"]==binding,"shared execution selection differs")
        with directory(Path(binding["compiler_root"]),peer) as fd:
            need(inode(os.fstat(fd))==g["generation_inode"] and
                 mount_id(fd)==g["state_backing"]["mount_id"],"approved compiler backing changed")
        return True

    def _area(self,project):
        return self.store.directory/hashlib.sha256(str(project).encode()).hexdigest()

    def _matching_grant(self,project,peer):
        prefix=hashlib.sha256(str(project).encode()).hexdigest()+"-"
        for p in self.approvals.glob(prefix+"*.json"):
            rid=p.name[len(prefix):-5]
            hex_id(rid,32)
            try:self.grant(project,peer,rid)
            except (OSError,SystemdBackendError,ValueError,KeyError):continue
            return True
        return False

    def _active(self):
        anchors=self.approvals/"workspace-anchors"
        if anchors.exists() or anchors.is_symlink():
            self.store._private(anchors)
            if any(anchors.iterdir()):return True
        # All records, including incomplete root creation, interlock ordinary
        # mutations. This intentionally fences globally when the candidate
        # is configured; no unsafe inference from Project name aliases.
        for area in self.store.directory.iterdir():
            self.store._private(area)
            for path in area.iterdir():
                self.store._private(path)
                if not (path/"record.json").exists():return True
                if self.store._read_record(path)["state"]!="released":return True
                if any(token(path/n) is not None for n in ("root","delta")):return True
                anchor=self.approvals/"workspace-anchors"/area.name/path.name
                if anchor.exists() or anchor.is_symlink():return True
        return False

    @contextmanager
    def guard(self,request):
        if request.get("operation") in READS:
            # Preserve independent ordinary inspection/log lanes during import.
            yield
            return
        # Separate lock from SharedStore's directory lock; protects admission
        # across configured daemon processes. External root actors/old daemon
        # must be excluded by the deployment owner before approval.
        fd=os.open(self.approvals,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            need(inode(os.fstat(fd))==inode(self.approvals.lstat()),"approval directory replaced")
            if not self.is_shared(request.get("operation")) and request.get("operation") not in READS:
                need(not self._active(),"shared execution owns privileged mutation admission")
            yield
        finally:os.close(fd)

    def _ordinary_quiet(self,project):
        # Require no retained ordinary resource or uncertain deletion. Old
        # callers cannot bypass the daemon fence once a shared root is active.
        area=self.ordinary.area(project)
        if area.exists() or area.is_symlink():
            need(area.is_dir() and not area.is_symlink(),"foreign ordinary build area")
            for item in area.iterdir():
                if item.name.endswith(".forget.json"):
                    need(self.ordinary._forget_record(item.with_name(item.name[:-12]))["state"]=="forgotten",
                         "ordinary resource deletion unresolved")
                    continue
                need(item.is_dir() and not item.is_symlink() and (item/"registration.json").is_file(),
                     "unresolved ordinary build resource")
                record=json.loads((item/"registration.json").read_text())
                need(record["state"]=="released" and not (item/"root").exists(),
                     "ordinary build root retained")
                for job in (item/"jobs").glob("*.json"):
                    info=json.loads(job.read_text())
                    need(info.get("process_cleanup_complete") is True,"ordinary build job retained")
                    self._absent(project,info)
        output=self.systemd._run(["busctl","--system","--json=short","call",
            "org.freedesktop.systemd1","/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager","ListUnitsByPatterns","asas",
            "0","1","zog-"+Path(project).name+"-*"])
        decoded=json.loads(output)
        need(decoded.get("type")=="a(ssssssouso)" and decoded.get("data")==[[]],
             "Project systemd units retained")
        self._project_cgroups_quiet(project)
        return True

    @staticmethod
    def _project_cgroups_quiet(project):
        for current,dirs,_files in os.walk("/sys/fs/cgroup",followlinks=False):
            need(not any(n.startswith("zog-"+project.name+"-") and
                         n.endswith((".service",".slice")) for n in dirs),"Project cgroup retained")

    def _absent(self,project,info):
        for unit in (info["unit_name"],info["slice_name"]):
            need(not self.systemd.observe(project_root=project,unit_name=unit)["exists"],
                 "shared or ordinary PID1 unit retained")
        # A unit can disappear before its cgroup. Match exact unit basenames
        # across cgroup v2; a surviving empty group is still not release proof.
        for current,dirs,_files in os.walk("/sys/fs/cgroup",followlinks=False):
            need(not set(dirs)&{info["unit_name"],info["slice_name"]},
                 "job cgroup still retained")
        return True

    def workspace_admit(self,project,binding,request,peer):
        self._ordinary_quiet(project)
        # One shared root owns global mutation admission. No other incomplete
        # or retained root is allowed even across differently named Projects.
        selected=self._area(project)/binding["root_id"]
        for area in self.store.directory.iterdir():
            for path in area.iterdir():
                if path!=selected:
                    need(self.store._read_record(path)["state"]=="released",
                         "another shared root retained")
        return True

    @staticmethod
    def _side(path,job):
        return path/"shared-jobs"/(job+".json")

    def _anchor_parent(self,path,job):
        return self.approvals/"workspace-anchors"/path.parent.name/path.name/job

    def _private_mkdir(self,path):
        if not path.exists() and not path.is_symlink():
            self._private_mkdir(path.parent)
            path.mkdir(mode=0o700)
            synchronize_directory(path.parent)
        self.store._private(path)

    @staticmethod
    def _mount_row(path):
        matches=[]
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            row=line.split()
            point=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),row[4]))
            need(path not in point.parents,"nested mount in workspace anchor")
            if point==path:matches.append(row)
        need(len(matches)<=1,"stacked workspace anchor mount")
        return matches[0] if matches else None

    def _check_anchor(self,item,*,allow_absent=False):
        path=Path(item["path"])
        row=self._mount_row(path)
        if row is None:
            need(allow_absent,"workspace anchor mount absent")
            return None
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            mid=mount_id(fd)
            need(inode(os.fstat(fd))==item["inode"] and mid==int(row[0])
                 and item["mount_id"] in (None,mid),"workspace anchor identity differs")
            return mid
        finally:os.close(fd)

    @staticmethod
    def _mount_namespace():
        # PID1 must resolve the exact same protected mount anchors. Do not
        # assume private-daemon namespaces or shared propagation are safe.
        need(inode(os.stat("/proc/self/ns/mnt"))==inode(os.stat("/proc/1/ns/mnt")),
             "daemon and PID1 mount namespaces differ")

    @staticmethod
    def _bind_fd(fd,target):
        libc=ctypes.CDLL(None,use_errno=True)
        mount=libc.mount
        mount.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_void_p]
        mount.restype=ctypes.c_int
        if mount(os.fsencode(f"/proc/self/fd/{fd}"),os.fsencode(target),None,4096,None):
            error=ctypes.get_errno()
            raise OSError(error,os.strerror(error))

    def _ensure_anchors(self,project,path,record,w,job,side,sidepath,peer):
        self._mount_namespace()
        parent=self._anchor_parent(path,job)
        expected={label:dict(path=str(parent/label),inode=w["identities"][label],mount_id=None)
                  for label in ("source","output")}
        if "anchors" not in side:
            need(not parent.exists() and not parent.is_symlink(),"unrecorded workspace anchor")
            side["anchors"]=expected
            replace_json(sidepath,side)
        anchors=side["anchors"]
        need(set(anchors)==set(expected) and all(
             anchors[k]["path"]==v["path"] and anchors[k]["inode"]==v["inode"]
             for k,v in expected.items()),"foreign workspace anchor intent")
        need(not side.get("anchor_cleanup"),"workspace anchor cleanup begun")
        self._private_mkdir(parent)
        need(set(p.name for p in parent.iterdir())<=set(expected),"foreign anchor entry")
        backing=self.backing_for(project,peer,record["binding"]["root_id"])
        for label,item in anchors.items():
            target=Path(item["path"])
            mid=self._check_anchor(item,allow_absent=True)
            if mid is None:
                need(item["mount_id"] is None,"recorded workspace anchor disappeared")
                self._private_mkdir(target)
                need(not any(target.iterdir()),"nonempty workspace anchor")
                with directory(Path(w["request"][label]),peer) as fd:
                    need(inode(os.fstat(fd))==item["inode"] and mount_id(fd)==backing,
                         "workspace backing changed before bind")
                    access(os.fstat(fd),peer,7)
                    self._bind_fd(fd,target)
                mid=self._check_anchor(item)
            item["mount_id"]=mid
            replace_json(sidepath,side)
        return {k:v["path"] for k,v in anchors.items()}

    def _anchor_bindings(self,path,job,side):
        parent=self._anchor_parent(path,job)
        anchors=side.get("anchors")
        need(type(anchors) is dict and set(anchors)=={"source","output"},"shared anchor intent absent")
        for label,item in anchors.items():
            need(item["path"]==str(parent/label) and item["mount_id"] is not None,
                 "foreign workspace anchor")
            self._check_anchor(item)
        return {k:v["path"] for k,v in anchors.items()}

    def _drop_anchors(self,path,job,side,sidepath):
        self._mount_namespace()
        parent=self._anchor_parent(path,job)
        anchors=side.get("anchors",{})
        if not anchors:
            need(not parent.exists() and not parent.is_symlink(),"unrecorded workspace anchor")
            return
        need(set(anchors)=={"source","output"},"invalid anchor cleanup intent")
        if not side.get("anchor_cleanup"):
            side["anchor_cleanup"]=True
            replace_json(sidepath,side)
        for label,item in anchors.items():
            target=parent/label
            need(item["path"]==str(target),"foreign workspace anchor cleanup")
            if self._check_anchor(item,allow_absent=True) is not None:
                libc=ctypes.CDLL(None,use_errno=True)
                umount=libc.umount2
                umount.argtypes=[ctypes.c_char_p,ctypes.c_int]
                umount.restype=ctypes.c_int
                if umount(os.fsencode(target),0):
                    error=ctypes.get_errno()
                    raise OSError(error,os.strerror(error))
            no_mounts(target)
            if target.exists() or target.is_symlink():
                self.store._private(target)
                need(not any(target.iterdir()),"nonempty retired anchor")
                target.rmdir();synchronize_directory(parent)
        for p in (parent,parent.parent,parent.parent.parent):
            if not p.exists():continue
            self.store._private(p)
            if any(p.iterdir()):break
            p.rmdir();synchronize_directory(p.parent)

    def _anchors_absent(self,path):
        parent=self.approvals/"workspace-anchors"/path.parent.name/path.name
        no_mounts(parent)
        need(not parent.exists() and not parent.is_symlink(),"workspace anchors retained")

    def _job_names(self,project,job):
        unit=f"zog-{project.name}-build{job}"
        return dict(unit_name=unit+".service",slice_name=unit+".slice")

    def _cleaned_job(self,project,path,side):
        job=side["job_id"]
        p=path/"jobs"/(job+".json")
        if side.get("preparation_absent") is True:
            need(not p.exists() and not p.is_symlink() and side.get("cancelled_before_start") is True,
                 "retired unprepared job has acquired a record")
            info=self._job_names(project,job)
        else:
            info=json.loads(p.read_text())
            need(info.get("process_cleanup_complete") is True,"shared cleanup evidence differs")
        need(side.get("cleaned") is True,"shared job cleanup unproven")
        self._absent(project,info)
        anchor=self._anchor_parent(path,job)
        no_mounts(anchor)
        need(not anchor.exists() and not anchor.is_symlink(),"cleaned anchor retained")
        return True

    def _retire_unstarted(self,project,path,side,sidepath,info):
        # A start is possible only after the protected ordinary record has
        # durably recorded start_attempted. Never retire an uncertain start.
        need(not info or not info.get("start_attempted"),"attempted start cannot be abandoned")
        self._absent(project,info or self._job_names(project,side["job_id"]))
        side["cancelled_before_start"]=True
        side["preparation_absent"]=info is None
        side["terminal"]=dict(success=False,reason="not-started")
        side["io"]=None
        # Durable cancellation fence BEFORE removing any prepared anchors.
        replace_json(sidepath,side)
        self._drop_anchors(path,side["job_id"],side,sidepath)
        if info is not None:
            info["process_cleanup_complete"]=True
            replace_json(path/"jobs"/(side["job_id"]+".json"),info)
        side["cleaned"]=True
        replace_json(sidepath,side)
        self._cleaned_job(project,path,side)

    @staticmethod
    def _historical(side):
        out=dict(exists=False,terminal=side.get("terminal"),io=side.get("io"),
                 last_live_io=side.get("last_live_io"),final_slice_io=side.get("final_slice_io"))
        if side.get("cancelled_before_start"):
            out.update(cancelled_before_start=True,preparation_absent=side["preparation_absent"],
                       start_attempted=False,process_cleanup_complete=True)
        return out

    def quiet(self,binding,workspace,success):
        project=project_of(binding);path=self._area(project)/binding["root_id"]
        no_mounts(path)
        self._anchors_absent(path)
        self._ordinary_quiet(project)
        if workspace:
            for label in ("source","output"):no_mounts(Path(workspace["request"][label]))
        selected=[]
        for p in (path/"shared-jobs").glob("*.json"):
            side=json.loads(p.read_text())
            self._cleaned_job(project,path,side)
            for p in side["workspace_paths"].values():no_mounts(Path(p))
            if workspace and side["workspace_request"]==workspace["id"]:
                selected.append(side)
        # No orphan job records (e.g. interrupted or foreign writer).
        for p in (path/"jobs").glob("*.json"):
            need(self._side(path,p.stem).is_file(),"unbound shared finite job")
        if success:
            need(bool(selected) and all(s.get("terminal",{}).get("success") is True for s in selected),
                 "successful terminal job evidence absent")
        return True

    def resolve_payload(self,project,compact,key,peer):
        """Exact Box-control package-result-v1 metadata reference."""
        fields(compact,"operation root_id package index prefix output result_identity replacement workspace_release inventory_ref")
        need(compact["operation"]=="integrate","reference requires integration")
        rid=compact["root_id"];hex_id(rid,32);hex_id(key)
        ref=compact["inventory_ref"]
        fields(ref,"kind rows_sha256 rows_count rows_bytes")
        hex_id(ref["rows_sha256"])
        need(ref["kind"]=="package-result-v1" and type(ref["rows_bytes"]) is int
             and 0<ref["rows_bytes"]<=64*1024*1024 and type(ref["rows_count"]) is int
             and ref["rows_count"]>=0,"invalid inventory reference bounds")
        grant=self.grant(project,peer,rid)
        binding=grant["selection"]
        attempt=binding["attempt_id"];package=compact["package"]
        need(type(attempt) is str and re.fullmatch(r"image-[0-9a-f]{32}",attempt)
             and type(package) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.-]*",package),
             "foreign inventory reference path")
        parent=project/"state/image-build/attempts"/attempt/"packages"/package
        need(compact["output"]==str(parent/"output"),"foreign inventory output")
        result=read_json(parent/"result.json",peer,grant["state_backing"]["mount_id"])
        rows=result["outputs"]
        need(type(rows) is list and len(rows)==ref["rows_count"],"inventory row count differs")
        raw=json.dumps(rows,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        need(len(raw)==ref["rows_bytes"] and hashlib.sha256(raw).hexdigest()==ref["rows_sha256"],
             "inventory bytes differ")
        need(result["identity"]==compact["result_identity"]==
             digest(dict(inputs=result["inputs"],outputs=rows)),"referenced result identity differs")
        payload={k:v for k,v in compact.items() if k!="inventory_ref"}
        payload["output_inventory"]=rows
        need(digest(payload)==key,"referenced request identity differs")
        return payload

    def dispatch(self,request,*,peer):
        peer=authenticated_build_peer(peer)
        op=request["operation"]
        common="operation shared_contract project_root"
        need(request.get("shared_contract")==CONTRACT,"unsupported shared contract")
        project=Path(request["project_root"])
        need(project.is_absolute() and project.resolve()==project,"foreign shared Project")
        if op=="shared_compilation_capabilities":
            fields(request,common)
            need(self.mode=="enabled" or self.mode is None and CAPABILITY_COMPLETE,
                 "shared capability not yet accepted")
            need(self.mode!="enabled" or peer[0]!=0,"journal-enabled shared execution requires nonroot peer")
            need(self._matching_grant(project,peer),"no selected shared Project/peer grant")
            return dict(contract=CONTRACT,features=["lifecycle","finite-jobs","authoritative-status",
                                                    "inventory-reference-v1","root-cleanup-proof-v1"])
        if op in ("shared_compilation_call","shared_compilation_status"):
            fields(request,common+" request request_id")
            req=request["request"];key=request["request_id"]
            need(type(req) is dict,"invalid shared request")
            if "inventory_ref" in req:req=self.resolve_payload(project,req,key,peer)
            if op.endswith("_status"):
                self.grant(project,peer,req["root_id"])
                return self.store.status(project,req,key,_peer=peer)
            if req.get("operation")=="release" and req.get("reason")=="abandoned":
                self.grant(project,peer,req["root_id"])
                own=self._area(project)/req["root_id"]
                if not (own/"record.json").exists():self._ordinary_quiet(project)
            if self.mode=="recovery":
                # An applying delta must roll forward its exact durable plan;
                # recovery mode never begins a new integration or recopy.
                applying=False
                if req.get("operation")=="integrate":
                    self.grant(project,peer,req["root_id"])
                    with self.store._locked(project,req["root_id"],readonly=True) as path:
                        if (path/"record.json").exists():
                            record=self.store._read_record(path,barrier=True)
                            pending=record.get("pending")
                            applying=bool(pending and pending["id"]==key and pending["phase"]=="applying")
                need(req.get("operation") in ("release","workspace-release") or applying,
                     "shared recovery mode refuses new execution/integration")
            if req.get("operation")=="open":
                need(self.mode!="enabled" or peer[0]!=0,"journal-enabled shared execution requires nonroot peer")
                self.authorize(project,req,peer)
                own=self._area(project)/req["root_id"]
                if not own.exists():
                    self.verify_generation(project,req,peer)
                    self._ordinary_quiet(project)
                for area in self.store.directory.iterdir():
                    for path in area.iterdir():
                        if path!=own:
                            need(self.store._read_record(path)["state"]=="released",
                                 "another shared root retained")
            return self.store.call(project,req,key,_peer=peer)
        if op=="shared_compilation_root_status":
            fields(request,common+" root_id")
            return self.root_status(project,request["root_id"],peer)
        need(op in JOBS,"unsupported shared finite operation")
        action=op.removeprefix("shared_build_")
        if action in ("prepare","start"):
            need(self.mode!="enabled" or peer[0]!=0,"journal-enabled shared execution requires nonroot peer")
        if self.mode=="recovery":
            need(action in ("observe","cancel","cleanup"),"shared recovery mode refuses new jobs")
        fields(request,common+" root_id workspace_id workspace_request job_id request_id"+
               (" request" if action in ("prepare","start") else
                " expected_invocation_id" if action=="cancel" else ""))
        return self.job(project,request,action,peer)

    def root_status(self,project,rid,peer):
        result=self.store.root_status(project,rid,_peer=peer)
        out=dict(root_id=rid,state=result["state"],
            binding=dict(project_root=str(project),uid=peer[0],gid=peer[1]),
            pending=result.get("pending"),prefix=result.get("prefix",[]),
            import_io=result.get("import_io"),integrations=result.get("integrations",[]),
            footprint_absent=False,jobs=[],cleanup_verified=False)
        path=self._area(project)/rid
        if path.exists():
            for p in sorted((path/"shared-jobs").glob("*.json")):
                side=json.loads(p.read_text())
                info_path=path/"jobs"/p.name
                info=json.loads(info_path.read_text()) if info_path.exists() else {}
                cleaned=side.get("cleaned") is True and (info.get("process_cleanup_complete") is True
                    or side.get("preparation_absent") is True and side.get("cancelled_before_start") is True
                    and not info_path.exists() and not info_path.is_symlink())
                out["jobs"].append(dict(job_id=side["job_id"],request_id=side["request_id"],
                    workspace_request=side["workspace_request"],invocation_id=side.get("invocation_id"),
                    process_cleanup_complete=cleaned,resources_released=cleaned,
                    terminal=side.get("terminal"),final_slice_io=side.get("final_slice_io")))
        # Mere current absence leaves the original approved open replayable.
        # Reclamation requires a durable released tombstone even for an open
        # that never reached the server. No fabricated receipt or local-only
        # absence proof can close privileged admission.
        if out["state"]=="released" and out["pending"] is None:
            try:
                self._ordinary_quiet(project)
                self._anchors_absent(path)
                no_mounts(path)
                # Whole Project PID1/cgroup inventory and original protected
                # store must agree. Missing manifest alone is not absence.
                need(result["footprint_absent"] is True and all(
                     j["process_cleanup_complete"] for j in out["jobs"]),"released cleanup differs")
                out["footprint_absent"]=out["cleanup_verified"]=True
            except (OSError,SystemdBackendError,ValueError,KeyError):
                pass
        from .protocol import MAX_MESSAGE
        need(len(json.dumps(dict(ok=True,result=out),separators=(",",":")).encode())<=MAX_MESSAGE,
             "shared root status exceeds bounded frame")
        return out

    def _workspace_guard(self,project,record,w,peer):
        self.authorize(project,record["binding"],peer)
        need(w is not None and w["released"] is None and record["state"]=="ready"
             and record["pending"] is None,"shared workspace not executable")
        for label in ("source","output"):
            p=Path(w["request"][label])
            no_mounts(p)
            with directory(p,peer) as fd:
                need(inode(os.fstat(fd))==w["identities"][label] and
                     mount_id(fd)==self.backing_for(project,peer,record["binding"]["root_id"]),"workspace inode/backing changed")

    def job(self,project,req,action,peer):
        rid,job,wid,wkey=(req[k] for k in ("root_id","job_id","workspace_id","workspace_request"))
        hex_id(rid,32);hex_id(job,32);hex_id(wid,32);hex_id(wkey)
        request_id=req["request_id"]
        need(type(request_id) is str and len(request_id)<=200 and
             re.fullmatch(r"r1-[0-9a-f]+-[0-9a-f]{32}-[0-9a-f]{64}",request_id) and
             hashlib.sha256(request_id.encode()).hexdigest()[:32]==job,"foreign shared job request identity")
        need(wid==wkey[:32],"foreign shared workspace identity")
        with self.store._locked(project,rid) as path:
            record=self.store._read_record(path,barrier=True)
            need(record["peer"]==list(peer) and record["project_root"]==str(project)
                 and record["binding"]["root_id"]==rid,"foreign shared execution identity")
            sidepath=self._side(path,job)
            # Retain historical readback and exact cleaned retry after the
            # workspace is integrated or the root has been released.
            if sidepath.exists() and action in ("observe","cleanup","cancel"):
                historical=json.loads(sidepath.read_text())
                need(historical["root_id"]==rid and historical["workspace_id"]==wid
                     and historical["workspace_request"]==wkey and historical["peer"]==list(peer)
                     and historical["request_id"]==request_id,
                     "foreign shared job binding")
                if historical.get("cleaned") is True:
                    self.authorize(project,record["binding"],peer)
                    self._cleaned_job(project,path,historical)
                    if action=="cleanup":return True
                    if action=="cancel":
                        need(historical.get("cancelled_before_start") is True and req["expected_invocation_id"] is None,
                             "cleaned cancellation identity differs")
                        return None
                    return self._historical(historical)
            w=record["workspace"]
            need(w is not None and w["id"]==wkey,"foreign workspace request")
            self.authorize(project,record["binding"],peer)
            need(w["released"] is None and record["state"]=="ready" and record["pending"] is None,
                 "shared workspace not executable")
            if action in ("prepare","start"):self._workspace_guard(project,record,w,peer)
            need(token(path/"root")==record["root_token"],"shared root replaced")
            backend=SharedFiniteBackend(self.systemd,path,record,w,self.journal_barrier)
            if action in ("prepare","start"):
                wire=req["request"]
                need(type(wire) is dict and wire.get("build_root_id")==rid and
                     wire.get("source_workspace_id")==wid+"-source" and
                     wire.get("output_workspace_id")==wid+"-output" and
                     "device_profile" not in wire,"shared job request differs")
                translated=canonical_request(dict(wire,source_workspace_id=rid+"-source",
                                                  output_workspace_id=rid+"-output"))
            sidepath=self._side(path,job)
            common=dict(root_id=rid,workspace_id=wid,workspace_request=wkey,job_id=job,
                        request_id=request_id,peer=list(peer))
            if sidepath.exists():
                side=json.loads(sidepath.read_text())
                need(all(side.get(k)==v for k,v in common.items()),"foreign shared job binding")
            else:
                need(action=="prepare" or action=="cancel" and req["expected_invocation_id"] is None,
                     "shared job was not prepared")
                if action=="prepare":
                    for prior_path in (path/"shared-jobs").glob("*.json"):
                        need(json.loads(prior_path.read_text()).get("cleaned") is True,
                             "shared workspace has unfinished privileged job intent")
                need(not (path/"jobs"/(job+".json")).exists() and not (path/"jobs"/(job+".json")).is_symlink(),
                     "unbound shared finite job")
                # IDs are never recycled within any shared root.
                for area in self.store.directory.iterdir():
                    for other in area.iterdir():
                        need(not self._side(other,job).exists(),"shared job identity reused")
                # Ensure no existing unit/slice can be mistaken for this job.
                for other in self.ordinary.area(project).glob("*/jobs/"+job+".json"):
                    raise SystemdBackendError("ordinary job identity reused")
                unit=f"zog-{project.name}-build{job}"
                self._absent(project,dict(unit_name=unit+".service",slice_name=unit+".slice"))
                side=dict(common,request=req.get("request"),cleaned=False,
                          workspace_paths={k:w["request"][k] for k in ("source","output")})
                if action=="cancel":side["cancelled_before_start"]=True
                replace_json(sidepath,side)
            if action in ("prepare","start"):
                need(wire==side["request"],"shared job request differs")
                need(not side["cleaned"] and not side.get("cancelled_before_start"),"shared job already cleaned or cancelled")
                if action=="start":
                    saved=json.loads((path/"jobs"/(job+".json")).read_text())
                    need(not saved.get("start_attempted"),"build start already attempted; inspect existing job")
                    bind=self._ensure_anchors(project,path,record,w,job,side,sidepath,peer)
                    backend=SharedFiniteBackend(self.systemd,path,record,w,self.journal_barrier,bind)
                method=getattr(backend,action)
                result=method(project_root=project,job_id=job,request=translated,_peer=peer)
                self._workspace_guard(project,record,w,peer)
                return dict(result,request=side["request"],shared_binding={k:common[k] for k in
                            ("root_id","workspace_id","workspace_request")},request_id=request_id)
            jobpath=path/"jobs"/(job+".json")
            info=json.loads(jobpath.read_text()) if jobpath.exists() else None
            if action=="cancel" and req["expected_invocation_id"] is None and (info is None or not info.get("start_attempted")):
                self._retire_unstarted(project,path,side,sidepath,info)
                return None
            if side.get("cancelled_before_start") and action=="cleanup":
                self._retire_unstarted(project,path,side,sidepath,info)
                return True
            need(info is not None,"shared job preparation unresolved")
            if info.get("start_attempted") and not side.get("anchor_cleanup"):
                bind=self._anchor_bindings(path,job,side)
                backend=SharedFiniteBackend(self.systemd,path,record,w,self.journal_barrier,bind)
            if action=="observe":
                if side["cleaned"]:return dict(exists=False,terminal=side.get("terminal"),io=side.get("io"),last_live_io=side.get("last_live_io"),final_slice_io=side.get("final_slice_io"))
                return self._observe(backend,project,record,w,job,info,side,sidepath,peer)
            if action=="cancel":
                hex_id(req["expected_invocation_id"],32)
                need(not side["cleaned"],"shared job already cleaned")
                observed=self._observe(backend,project,record,w,job,info,side,sidepath,peer)
                need(observed.get("exists") and observed.get("invocation_id")==req["expected_invocation_id"],
                     "cancel invocation differs")
                return backend.cancel(project_root=project,job_id=job,build_root_id=rid,
                                      expected_invocation_id=req["expected_invocation_id"],_peer=peer)
            need(action=="cleanup","unsupported shared job action")
            if side["cleaned"]:
                self._absent(project,info)
                return True
            if info.get("start_attempted"):
                self._observe(backend,project,record,w,job,info,side,sidepath,peer)
                side=json.loads(sidepath.read_text())
                need("terminal" in side,"shared terminal evidence unresolved")
                # A service cgroup may disappear on exit. Its dedicated active
                # slice is retained until cleanup; sample cumulative subtree
                # counters before any stop/release. Keep earlier evidence if
                # an interrupted cleanup already removed that slice.
                final_slice=self._slice_sample(project,info)
                if final_slice["available"] or "final_slice_io" not in side:
                    side["final_slice_io"]=final_slice
                evidence=self._io_evidence(job,side.get("invocation_id"),final_slice)
                if evidence is not None:side["cgroup_io"]=evidence
                replace_json(sidepath,side)
            else:
                self._absent(project,info)
                side["terminal"]=dict(success=False,reason="not-started")
                side["io"]=None
                replace_json(sidepath,side)
            # Terminal and I/O evidence was durably saved before PID1 cleanup.
            if not backend.cleanup(project_root=project,job_id=job,build_root_id=rid,_peer=peer):
                return False
            self._absent(project,info)
            no_mounts(path)
            self._drop_anchors(path,job,side,sidepath)
            self.authorize(project,record["binding"],peer)
            side["cleaned"]=True
            replace_json(sidepath,side)
            return True

    def _slice_sample(self,project,info):
        unit=info["slice_name"]
        observed=self.systemd.observe(project_root=project,unit_name=unit)
        if not observed["exists"]:
            return dict(cgroup=None,devices=None,manager_read_bytes=None,manager_write_bytes=None,
                        sampled_at=time.time(),available=False)
        need(observed.get("transient") is True and not observed.get("drop_in_paths"),
             "shared job slice identity differs")
        obj=self.systemd._get_unit_path(unit)
        need(obj is not None and self.systemd._get_property(obj,"org.freedesktop.systemd1.Slice","IOAccounting") is True,
             "shared job slice accounting differs")
        sample=io_sample(self.systemd,unit,observed.get("control_group"))
        sample["available"]=any(sample[k] is not None for k in ("devices","manager_read_bytes","manager_write_bytes"))
        return sample

    @staticmethod
    def _io_evidence(job,invocation,sample):
        if not invocation or sample.get("devices") is None:return None
        text="".join(device+" "+" ".join(k+"="+str(v) for k,v in sorted(values.items()))+"\n"
                     for device,values in sorted(sample["devices"].items()))
        need(len(text)<=65536,"cgroup I/O evidence exceeds bounded record")
        return dict(job_id=job,boot_id=boot_id(),invocation_id=invocation,io_stat=text)

    def _recover_hook(self,backend,project,record,job,info,side,raw,peer):
        # BuildBackend has already authenticated the broker's ordinary
        # exit evidence. Require the extra shared bind/limit evidence too.
        token=info.get("journal_barrier_token")
        if not token or not self.journal_barrier or raw.get("journal_barrier",{}).get("status")!="synchronized":
            return None
        evidence=self.journal_barrier.evidence(token,unit=info["unit_name"],job_id=job,uid=peer[0])
        if evidence is None:return None
        props=evidence["properties"];inv=evidence["invocation_id"];hex_id(inv,32)
        need(inv!="0"*32 and side.get("invocation_id",inv)==inv and evidence["boot_id"]==boot_id(),
             "shared exit hook invocation differs")
        request=info["request"];limits=request["resource_limits"]
        expected=dict(IOAccounting=True,PrivateDevices=True,PrivateTmp=True,MountAPIVFS=True,
                      MemoryMax=limits["memory-maximum-bytes"],TasksMax=limits["thread-count-maximum"],
                      Slice=info["slice_name"],Transient=True)
        need(all(props.get(k)==v for k,v in expected.items()) and not props.get("DropInPaths")
             and props.get("FragmentPath") in ("","/run/systemd/transient/"+info["unit_name"]),
             "shared exit hook properties differ")
        binds=[[side["anchors"][k]["path"],"/image-build/"+k] for k in ("source","output")]
        readonly=[[str(self.journal_barrier.socket_path.parent),"/run/zog-journal"],
                  [str(self.journal_barrier.helper),"/run/zog-journal/wait"]]
        need(self.systemd._normalize_bind_paths(props.get("BindPaths"))==binds and
             self.systemd._normalize_bind_paths(props.get("BindReadOnlyPaths"))==readonly and
             self.systemd._normalize_exec_start(props.get("ExecStopPost"))==["/run/zog-journal/wait",token],
             "shared exit hook bind or command differs")
        # No live service/cgroup remains; the retained slice may still exist.
        need(self.systemd._get_unit_path(info["unit_name"]) is None,"shared service still exists")
        for current,dirs,_files in os.walk("/sys/fs/cgroup",followlinks=False):
            need(info["unit_name"] not in dirs,"shared service cgroup retained")
        sl=self.systemd.observe(project_root=project,unit_name=info["slice_name"])
        if sl.get("control_group"):
            need(backend.cgroup_empty(sl["control_group"]),"shared slice contains processes")
        sample=self._slice_sample(project,info)
        side["io"]=dict(cgroup=None,devices=None,manager_read_bytes=None,manager_write_bytes=None,
                        sampled_at=time.time(),retained_slice=sample)
        measured=self._io_evidence(job,inv,sample)
        if measured is not None:side["cgroup_io"]=measured
        code,status,ended=(evidence[k] for k in ("ExecMainCode","ExecMainStatus","ExecMainExitTimestampMonotonic"))
        need(type(code) is int and code in (1,2,3) and type(status) is int and
             type(ended) is int and ended>0,"shared exit hook terminal evidence malformed")
        side["invocation_id"]=inv
        return dict(invocation_id=inv,boot_id=boot_id(),code=code,status=status,ended=ended,
                    result=evidence["result"],journal_status="synchronized",
                    success=code==1 and status==0 and evidence["result"]=="success")

    def _observe(self,backend,project,record,w,job,info,side,sidepath,peer):
        raw=backend.observe(project_root=project,job_id=job,
                            build_root_id=record["binding"]["root_id"],_peer=peer)
        if not raw.get("exists"):
            # Missing unit is not proof of success. Only a previously verified
            # terminal readback is accepted by this adapter; do not leak a
            # less-specific isolated exit-hook result to the shared client.
            raw.pop("terminal_evidence",None)
            saved=side.get("terminal")
            if saved is None:
                saved=self._recover_hook(backend,project,record,job,info,side,raw,peer)
                if saved is not None:
                    side["terminal"]=saved
                    replace_json(sidepath,side)
            if saved and saved.get("invocation_id") and saved.get("boot_id")==boot_id():
                inv=saved["invocation_id"]
                raw.update(invocation_id=inv,terminal_evidence=dict(boot_id=saved["boot_id"],
                    invocation_id=inv,ExecMainCode=saved["code"],ExecMainStatus=saved["status"],
                    ExecMainExitTimestampMonotonic=saved["ended"],result=saved["result"]))
                if side.get("cgroup_io"):raw["cgroup_io"]=side["cgroup_io"]
                raw["shared_terminal"]=saved
            return raw
        props=dict(raw["properties"])
        unit=info["unit_name"]
        need(raw.get("transient") is True and not raw.get("drop_in_paths") and
             props["BindPaths"]==[[side["anchors"]["source"]["path"],"/image-build/source"],
                                  [side["anchors"]["output"]["path"],"/image-build/output"]],
             "shared service bind/identity differs")
        inv=raw.get("invocation_id");hex_id(inv,32);need(inv!="0"*32,"missing invocation")
        need(side.get("invocation_id",inv)==inv,"shared job invocation replaced")
        side["invocation_id"]=inv
        child=raw.get("child_identity")
        if child:
            root=Path("/proc")/str(child["pid"])/"root"
            try:
                matches=inode(root.stat())==record["root_token"][:2] and all(
                    inode((root/"image-build"/label).stat())==side["anchors"][label]["inode"]
                    for label in ("source","output"))
            except FileNotFoundError as exc:
                # A short-lived command may exit between PID1 and /proc
                # readback. Do not fabricate success; retry observation only.
                raise SystemdBackendError("live shared child mount readback disappeared") from exc
            need(matches,"live shared mount identity differs")
        obj=self.systemd._get_unit_path(unit)
        need(obj is not None,"shared service disappeared during readback")
        service="org.freedesktop.systemd1.Service"
        request=info["request"];limits=request["resource_limits"]
        expected={"IOAccounting":True,"PrivateDevices":True,"PrivateTmp":True,
                  "MountAPIVFS":True,"MemoryMax":limits["memory-maximum-bytes"],
                  "TasksMax":limits["thread-count-maximum"]}
        for key,value in expected.items():
            need(self.systemd._get_property(obj,service,key)==value,"shared property differs: "+key)
        sample=io_sample(self.systemd,unit,raw.get("control_group"))
        sample["retained_slice"]=self._slice_sample(project,info)
        if raw.get("active_state") not in ("inactive","failed"):
            side["last_live_io"]=sample
        side["io"]=sample
        evidence=self._io_evidence(job,inv,sample["retained_slice"])
        if evidence is None:evidence=self._io_evidence(job,inv,sample)
        if evidence is not None:side["cgroup_io"]=evidence
        if raw.get("active_state") in ("inactive","failed") and raw.get("cgroup_empty") is True:
            code,status,ended=(raw.get(k) for k in ("ExecMainCode","ExecMainStatus","ExecMainExitTimestampMonotonic"))
            journal=raw.get("journal_barrier",{}).get("status")
            need(type(code) is int and code in (1,2,3) and type(status) is int and
                 type(ended) is int and ended>0 and
                 (journal=="synchronized" if info.get("journal_barrier_token") or self.mode=="enabled"
                  else journal=="not-enabled"),
                 "shared terminal result unknown")
            terminal=dict(invocation_id=inv,boot_id=boot_id(),code=code,status=status,
                          ended=ended,result=raw.get("result"),journal_status=journal,
                          success=code==1 and status==0 and raw.get("result")=="success")
            need(side.get("terminal",terminal)==terminal,"shared terminal evidence changed")
            side["terminal"]=terminal
        replace_json(sidepath,side)
        if side.get("cgroup_io"):raw["cgroup_io"]=side["cgroup_io"]
        raw["shared_io"]=side["io"]
        raw["last_live_io"]=side.get("last_live_io")
        if "terminal" in side:raw["shared_terminal"]=side["terminal"]
        return raw
