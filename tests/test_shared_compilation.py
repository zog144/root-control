"""Disposable actual filesystem tests for the shared storage candidate."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

import pytest

from zog.root_control import shared_compilation as s
from zog.root_control.systemd import SystemdBackendError

pytestmark=pytest.mark.skipif(os.geteuid()!=0 or os.getegid()!=0,reason="actual root disposable store")
HEADER="Generated test menu.\n\x1f\nFile: dir,  Node: Top\n\n* Menu:\n\nTools\n"


def rows(root,full):
    result=[]
    for p in sorted(root.rglob("*")):
        st=p.lstat()
        r=dict(path=p.relative_to(root).as_posix(),mode=stat.S_IMODE(st.st_mode))
        if p.is_symlink():r.update(kind="symlink",target=os.readlink(p))
        elif p.is_dir():r.update(kind="directory")
        else:
            r["kind"]="file"
            if full:r["sha256"]=hashlib.sha256(p.read_bytes()).hexdigest()
        result.append(r)
    return result


def write(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(data if isinstance(data,bytes) else data.encode())


def save(path,data):
    write(path,json.dumps(data,sort_keys=True))


class Fixture:
    def __init__(self,base,policy):
        self.policy=policy;self.full=policy=="full"
        self.project=base/"project";self.project.mkdir()
        self.store=base/"store";self.store.mkdir(mode=0o700)
        self.allow=True;self.cleaned=True;self.success=True
        self.backend=s.SharedStore(self.store,authorize=lambda *_:self.allow,
            workspace_admit=lambda *_:True,
            quiet=lambda binding,workspace,success:self.cleaned and (not success or self.success))
        self.pipeline="a"*32;self.attempt="image-"+"b"*32
        inputs=dict(kind="toolchain",stage=2,integrity_policy="full")
        self.generation=s.digest(inputs)
        self.source=self.project/"state/image-build/generations"/self.generation/"root"
        write(self.source/"usr/bin/compiler",b"C"*8192)
        write(self.source/"usr/bin/old",b"old")
        write(self.source/s.INFO,HEADER+"* Old: (old). Original.\n")
        (self.source/"run/empty").mkdir(parents=True)
        (self.source/"bin").symlink_to("usr/bin")
        self.original=rows(self.source,True)
        old=[r for r in self.original if r["path"] in ("usr","usr/bin","usr/bin/old")]
        rec=dict(inputs={"package":"old"},outputs=old);rec["identity"]=s.digest(rec)
        self.manifest=dict(schema=2,generation=self.generation,kind="toolchain",stage=2,self_hosted=True,inputs=inputs,
                           outputs=self.original,packages={"alpha":rec})
        save(self.source.parent/"manifest.json",self.manifest)
        self.rid=s.digest(dict(pipeline=self.pipeline,attempt=self.attempt,contract=s.CONTRACT))[:32]
        self.open=dict(operation="open",contract=s.CONTRACT,pipeline_id=self.pipeline,
            attempt_id=self.attempt,root_id=self.rid,compiler_generation=self.generation,
            compiler_root=str(self.source),compiler_manifest_identity=s.digest(self.manifest),
            integrity_policy=policy,package_order=["alpha","beta"])
        self.path=self.store/hashlib.sha256(str(self.project).encode()).hexdigest()/self.rid
        self.root=self.path/"root"
    def call(self,req,peer=(0,0)):
        return self.backend.call(str(self.project),req,s.digest(req),_peer=peer)
    def record(self):
        return json.loads((self.path/"record.json").read_text())
    def workspace(self,package):
        prefix=self.record()["prefix"]
        p=self.project/"state/image-build/attempts"/self.attempt/"packages"/package
        (p/"source").mkdir(parents=True);(p/"output").mkdir()
        inputs=dict(toolchain=self.generation,compilation_environment="shared",
                    integrity_policy=self.policy,shared_prefix=prefix,package=package)
        prep=dict(inputs=inputs,shared_root=dict(root_id=self.rid,
            compiler_generation=self.generation,compiler_manifest_identity=s.digest(self.manifest),
            prefix=prefix))
        save(p/"prepared.json",prep)
        req=dict(operation="workspace-open",root_id=self.rid,package=package,source=str(p/"source"),
                 output=str(p/"output"),preparation_identity=s.digest(prep),prefix=prefix)
        self.call(req)
        return p,req,inputs
    def result(self,package,*,conflict=False,reserved=False):
        p,req,inputs=self.workspace(package)
        output=p/"output"
        write(output/("usr/bin/compiler" if conflict else "usr/bin/"+package),package)
        write(output/s.INFO,HEADER+f"* {package}: ({package}). New.\n")
        if reserved:write(output/"image-build/source/foreign","bad")
        release=dict(operation="workspace-release",root_id=self.rid,package=package,
                     workspace_request=s.digest(req))
        self.cleaned=False
        with pytest.raises(SystemdBackendError,match="cleanup unproven"):self.call(release)
        self.cleaned=True
        receipt=self.call(release)
        assert self.call(release)==receipt
        result=dict(inputs=inputs,outputs=rows(output,self.full));result["identity"]=s.digest(result)
        save(p/"result.json",result)
        replacement=({"policy":s.REPLACEMENT,"packages":{package:self.manifest["packages"][package]["identity"]}}
                     if package in self.manifest["packages"] else {})
        return dict(operation="integrate",root_id=self.rid,package=package,index=len(req["prefix"]),
            prefix=req["prefix"],output=str(output),result_identity=result["identity"],
            output_inventory=result["outputs"],replacement=replacement,workspace_release=s.digest(receipt))


@pytest.fixture
def make():
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="zog-shared-root-test-") as d:
        yield lambda policy="development":Fixture(Path(d),policy)


@pytest.mark.parametrize("policy",["full","development","development-final-sha256"])
def test_single_import_two_deltas_and_release(make,policy,monkeypatch):
    f=make(policy);calls=[]
    original=s.snapshot
    def observe(*args,**kwargs):
        calls.append((args[0],kwargs["full"]))
        return original(*args,**kwargs)
    monkeypatch.setattr(s,"snapshot",observe)
    opened=f.call(f.open);assert f.call(f.open)==opened
    assert f.root.is_dir() and f.root!=f.source
    first=f.record()["io"]
    expected=sum((f.source/r["path"]).stat().st_size for r in f.original if r["kind"]=="file")
    assert first["completed_full_imports"]==1
    assert first["bytes_read"]==first["bytes_written"]==expected
    assert first["hash_bytes"]==(expected if f.full else 0)
    compiler=(f.root/"usr/bin/compiler").stat()
    assert not compiler.st_mode&0o222
    assert not (f.root/"run/empty").exists()
    assert (f.root/"image-build/source").is_dir()
    for package in ("alpha","beta"):
        req=f.result(package)
        f.success=False
        with pytest.raises(SystemdBackendError,match="terminal job"):f.call(req)
        f.success=True
        receipt=f.call(req);assert f.call(req)==receipt
        assert (f.root/"usr/bin"/package).read_text()==package
        assert (f.root/"usr/bin/compiler").stat().st_ino==compiler.st_ino
        assert not (f.root/"usr/bin/old").exists()
        assert not (f.root/"usr/bin"/package).stat().st_mode&0o222
    assert len(calls)==3 and [p for p,_ in calls].count(f.source)==1
    assert (f.root/s.INFO).read_text()==s.compose_info((f.source/s.INFO).read_text(),
             HEADER+"* alpha: (alpha). New.\n",HEADER+"* beta: (beta). New.\n")
    assert len(f.record()["integrations"])==2
    assert f.record()["integrations"][0]["io"]["removed_regular_bytes"]==3
    assert all(x["io"]["completed_path_barriers"]>0 and
               x["io"]["apply_sync_calls"]==x["io"]["completed_path_barriers"] and
               x["io"]["sync_calls"]>0 and x["io"]["sync_elapsed_seconds"]>=0 and
               x["io"]["apply_sync_elapsed_seconds"]>=0 for x in f.record()["integrations"])
    assert f.record()["integrations"][0]["io"]["replaced_info_bytes"]>0
    assert rows(f.source,True)==f.original
    release=dict(operation="release",root_id=f.rid,reason="complete",prefix=f.record()["prefix"])
    r=f.call(release);assert f.call(release)==r and not f.root.exists()
    assert f.call(f.open)==opened
    assert f.backend.root_status(str(f.project),f.rid,_peer=(0,0))["footprint_absent"] is True
    assert rows(f.source,True)==f.original


@pytest.mark.parametrize("cut",["before-rename","after-rename","after-unlink"])
def test_actual_exit_and_exact_delta_retry(make,cut,monkeypatch):
    f=make();f.call(f.open);req=f.result("alpha")
    old_replace=os.replace;old_unlink=Path.unlink
    pid=os.fork()
    if pid==0:
        def replace(src,dst,*a,**k):
            target=Path(dst)
            if target==f.root/"usr/bin/alpha" and cut in ("before-rename","after-rename"):
                if cut=="after-rename":old_replace(src,dst,*a,**k)
                os._exit(73)
            return old_replace(src,dst,*a,**k)
        def unlink(path,*a,**k):
            result=old_unlink(path,*a,**k)
            if path==f.root/"usr/bin/old" and cut=="after-unlink":os._exit(73)
            return result
        os.replace=replace;Path.unlink=unlink
        try:f.call(req)
        except BaseException:os._exit(74)
        os._exit(75)
    assert os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])==73
    assert f.record()["pending"]["phase"]=="applying"
    assert f.backend.status(str(f.project),req,s.digest(req),_peer=(0,0))["state"]=="pending"
    assert f.record()["prefix"]==[]
    with pytest.raises(SystemdBackendError,match="mutation pending"):
        f.call(dict(operation="release",root_id=f.rid,reason="abandoned"))
    monkeypatch.setattr(s,"snapshot",lambda *_a,**_k:pytest.fail("delta recopied on applying retry"))
    receipt=f.call(req);assert f.call(req)==receipt
    assert (f.root/"usr/bin/alpha").read_text()=="alpha"
    assert not (f.root/"usr/bin/old").exists()
    assert len(f.record()["prefix"])==1 and rows(f.source,True)==f.original


@pytest.mark.parametrize("case",["collision","reserved","foreign-replacement","stale-prefix"])
def test_refusals_preserve_root_and_explicit_abandon(make,case):
    f=make();f.call(f.open)
    before=rows(f.root,True)
    req=f.result("alpha",conflict=case=="collision",reserved=case=="reserved")
    if case=="foreign-replacement":req["replacement"]={}
    if case=="stale-prefix":req["prefix"]=[{}]
    with pytest.raises(SystemdBackendError):f.call(req)
    assert rows(f.root,True)==before
    assert f.record()["prefix"]==[]
    assert f.call(dict(operation="release",root_id=f.rid,reason="abandoned"))["state"]=="released"
    assert rows(f.source,True)==f.original



def refresh_compiler_inventory(f):
    f.original=rows(f.source,True)
    f.manifest["outputs"]=f.original
    save(f.source.parent/"manifest.json",f.manifest)
    f.open["compiler_manifest_identity"]=s.digest(f.manifest)


def mount_placeholders(f):
    for label in ("source","output"):
        (f.source/"image-build"/label).mkdir(parents=True)
    for p in (f.source/"image-build",f.source/"image-build/source",f.source/"image-build/output"):
        p.chmod(0o755)
    refresh_compiler_inventory(f)


@pytest.mark.parametrize("policy",["full","development","development-final-sha256"])
def test_initial_reserved_empty_scaffolds(make,policy):
    f=make(policy)
    mount_placeholders(f)
    opened=f.call(f.open)
    assert opened["state"]=="ready" and f.call(f.open)==opened
    for rel in ("image-build","image-build/source","image-build/output"):
        source=f.source/rel; target=f.root/rel
        assert target.is_dir() and stat.S_IMODE(target.stat().st_mode)==0o555
        assert source.stat().st_ino!=target.stat().st_ino
        assert rel not in f.record()["base"] and rel not in f.record()["tokens"]
    assert not list((f.root/"image-build/source").iterdir())
    assert not list((f.root/"image-build/output").iterdir())
    assert f.record()["io"]["completed_full_imports"]==1
    assert rows(f.source,True)==f.original
    assert f.call(dict(operation="release",root_id=f.rid,reason="abandoned"))["state"]=="released"


@pytest.mark.parametrize("path,kind",[
    ("image-build/unknown","directory"),
    ("image-build/source/unknown","directory"),
    ("image-build/output/foreign","file"),
    ("image-build/source","symlink"),
    ("image-build/output","file"),
    ("image-build","symlink"),
])
def test_initial_reserved_foreign_manifest_refused(make,path,kind):
    f=make()
    mount_placeholders(f)
    p=f.source/path
    if p.is_dir():shutil.rmtree(p)
    if kind=="directory":p.mkdir()
    elif kind=="file":write(p,"foreign")
    else:p.symlink_to("/tmp")
    refresh_compiler_inventory(f)
    with pytest.raises(SystemdBackendError,match="reserved image-build mount path"):
        f.call(f.open)
    assert not f.path.exists()
    assert f.backend.status(str(f.project),f.open,s.digest(f.open),_peer=(0,0))["state"]=="absent"


@pytest.mark.parametrize("case",["unlisted-child","substituted-symlink"])
def test_initial_reserved_actual_substitution_refused(make,case):
    f=make()
    mount_placeholders(f)
    p=f.source/"image-build/source"
    if case=="unlisted-child":
        write(p/"foreign","foreign")
        error="unexpected shared input path"
    else:
        p.rmdir();p.symlink_to("/tmp")
        error="shared input metadata differs"
    with pytest.raises(SystemdBackendError,match=error):f.call(f.open)
    assert f.record()["state"]=="opening"


@pytest.mark.parametrize("label",["image-build","image-build/source","image-build/output"])
def test_package_reserved_empty_scaffold_still_refused(make,label):
    f=make()
    f.call(f.open)
    req=f.result("alpha")
    output=Path(req["output"])
    (output/label).mkdir(parents=True)
    result=json.loads((output.parent/"result.json").read_text())
    result["outputs"]=rows(output,f.full)
    result["identity"]=s.digest({k:v for k,v in result.items() if k!="identity"})
    save(output.parent/"result.json",result)
    req.update(output_inventory=result["outputs"],result_identity=result["identity"])
    with pytest.raises(SystemdBackendError,match="reserved image-build mount path"):
        f.call(req)
    assert f.record()["prefix"]==[]


def test_full_import_mismatch_and_no_automatic_recopy(make):
    f=make("full")
    (f.source/"usr/bin/compiler").write_bytes(b"wrong")
    with pytest.raises(SystemdBackendError,match="content hash differs"):f.call(f.open)
    assert f.record()["state"]=="opening"
    with pytest.raises(SystemdBackendError,match="not ready"):f.call(f.open)
    assert f.call(dict(operation="release",root_id=f.rid,reason="abandoned"))["state"]=="released"


def test_generation_and_peer_authority(make):
    f=make();f.allow=False
    with pytest.raises(SystemdBackendError,match="not authorized"):f.call(f.open)
    f.allow=True
    with pytest.raises(SystemdBackendError,match="exact Project generation"):
        f.call(dict(f.open,compiler_root=str(f.source.parent)))
    with pytest.raises(SystemdBackendError,match="request identity differs"):
        f.backend.call(str(f.project),f.open,"0"*64,_peer=(0,0))
    f.call(f.open)
    with pytest.raises(SystemdBackendError):f.call(f.open,peer=(65534,65534))
    assert f.record()["prefix"]==[]


@pytest.mark.skipif(os.environ.get("ZOG_SHARED_MOUNTS")!="1",reason="private mount lane")
@pytest.mark.parametrize("rel",["usr/bin","image-build/source","image-build/output"])
def test_same_device_bind_substitution_refused(make,rel):
    f=make()
    if rel.startswith("image-build/"):mount_placeholders(f)
    p=f.source/rel
    subprocess.run(["mount","--bind",str(p),str(p)],check=True)
    try:
        with pytest.raises(SystemdBackendError,match="mount or inode substituted"):
            f.call(f.open)
        assert f.record()["state"]=="opening"
    finally:subprocess.run(["umount",str(p)],check=True)


def test_status_absence_receipts_and_telemetry_without_creation(make):
    f=make()
    def status(req):return f.backend.status(str(f.project),req,s.digest(req),_peer=(0,0))
    assert status(f.open)["state"]=="absent"
    assert list(f.store.iterdir())==[]
    opened=f.call(f.open)
    assert status(f.open)==opened
    assert opened["binding"]==dict(project_root=str(f.project),uid=0,gid=0)
    req=f.result("alpha")
    assert status(req)["state"]=="absent"
    receipt=f.call(req)
    before=(f.path/"record.json").read_bytes()
    assert status(req)==receipt
    info=f.backend.root_status(str(f.project),f.rid,_peer=(0,0))
    assert info["import_io"]["completed_full_imports"]==1
    assert len(info["integrations"])==1
    assert not info["footprint_absent"]
    assert (f.path/"record.json").read_bytes()==before


def test_eight_package_storage_import_count_independent_of_package_count(make,monkeypatch):
    f=make()
    f.open["package_order"]=["alpha","beta"]+[f"pkg{i}" for i in range(3,9)]
    calls=[]
    orig=s.snapshot
    def copy(source,*args,**kwargs):
        calls.append(source)
        return orig(source,*args,**kwargs)
    monkeypatch.setattr(s,"snapshot",copy)
    f.call(f.open)
    for package in f.open["package_order"]:f.call(f.result(package))
    record=f.record()
    assert record["io"]["completed_full_imports"]==1
    assert len(record["integrations"])==8
    assert len(calls)==9 and calls.count(f.source)==1
    assert record["io"]["hash_bytes"]==0
    assert all(r["io"]["hash_bytes"]==0 for r in record["integrations"])
    assert rows(f.source,True)==f.original


def execution_grant(f):
    from zog.root_control import shared_execution as e
    from zog.root_control.build import BuildBackend
    from zog.root_control.systemd import BusctlSystemdBackend
    approvals=f.store.parent/"approvals";approvals.mkdir(mode=0o700,exist_ok=True)
    grant=dict(schema="zog-shared-execution-selection-v1",project=str(f.project),peer=[0,0],
               selection=f.open,project_backing=e.backing_identity(f.project,(0,0)),
               state_backing=e.backing_identity(f.project/"state",(0,0)),
               generation_inode=s.inode(f.source.stat()))
    p=approvals/(hashlib.sha256(str(f.project).encode()).hexdigest()+"-"+f.rid+".json")
    save(p,grant);p.chmod(0o600)
    systemd=BusctlSystemdBackend()
    return e.SharedExecution(systemd,f.store,approvals,BuildBackend(systemd,directory=f.store.parent/"ordinary"))


def test_oversize_package_result_reference_exact_box_wire(make):
    from zog.box_control.shared_protocol import wire_request
    f=make();execution=execution_grant(f)
    output=f.project/"state/image-build/attempts"/f.attempt/"packages/alpha/output"
    # Exercise the metadata codec with >1 MiB of real canonical rows without
    # constructing a second filesystem tree just for the transport test.
    outputs=[dict(path="usr",kind="directory",mode=0o755),dict(path="usr/share",kind="directory",mode=0o755)]
    outputs.extend(dict(path=f"usr/share/{i:06d}-"+"x"*80,kind="file",mode=0o644) for i in range(9000))
    result=dict(inputs={"policy":"development"},outputs=outputs)
    result["identity"]=s.digest(result)
    save(output.parent/"result.json",result)
    req=dict(operation="integrate",root_id=f.rid,package="alpha",index=0,prefix=[],
             output=str(output),result_identity=result["identity"],output_inventory=outputs,
             replacement={},workspace_release="a"*64)
    key=s.digest(req)
    compact=wire_request(f.project,req,key,"call")
    assert "inventory_ref" in compact and "output_inventory" not in compact
    assert compact["inventory_ref"]["rows_bytes"]>1024*1024
    assert execution.resolve_payload(f.project,compact,key,(0,0))==req
    for field,value in (("rows_bytes",64*1024*1024+1),("rows_count",1),("rows_sha256","0"*64)):
        bad=dict(compact,inventory_ref=dict(compact["inventory_ref"],**{field:value}))
        with pytest.raises(SystemdBackendError):execution.resolve_payload(f.project,bad,key,(0,0))
    with pytest.raises(SystemdBackendError,match="foreign inventory output"):
        execution.resolve_payload(f.project,dict(compact,output=str(output.parent)),key,(0,0))
    with pytest.raises(SystemdBackendError,match="request identity"):
        execution.resolve_payload(f.project,compact,"0"*64,(0,0))
    original=output.parent/"result.json"
    other=original.with_name("foreign.json");original.rename(other);original.symlink_to(other)
    with pytest.raises((OSError,SystemdBackendError)):
        execution.resolve_payload(f.project,compact,key,(0,0))
    assert not f.path.exists()


@pytest.mark.skipif(os.environ.get("ZOG_SHARED_MOUNTS")!="1",reason="private mount lane")
def test_explicit_state_mount_selection_and_substitution(make):
    f=make()
    state=f.project/"state"
    subprocess.run(["mount","--bind",str(state),str(state)],check=True)
    try:
        execution=execution_grant(f)
        grant=execution.grant(f.project,(0,0),f.rid)
        assert grant["project_backing"]["mount_id"]!=grant["state_backing"]["mount_id"]
        assert grant["project_backing"]["major_minor"]==grant["state_backing"]["major_minor"]
        execution.verify_generation(f.project,f.open,(0,0))
        assert execution.store.call(f.project,f.open,s.digest(f.open),_peer=(0,0))["state"]=="ready"
        assert f.record()["io"]["completed_full_imports"]==1
        # Same source, same inode, another mount instance must fail.
        subprocess.run(["mount","--bind",str(state),str(state)],check=True)
        try:
            with pytest.raises(SystemdBackendError,match="approved Project or STATE backing changed"):
                execution.store.call(f.project,f.open,s.digest(f.open),_peer=(0,0))
        finally:subprocess.run(["umount",str(state)],check=True)
        release=dict(operation="release",root_id=f.rid,reason="abandoned")
        assert execution.store.call(f.project,release,s.digest(release),_peer=(0,0))["state"]=="released"
    finally:subprocess.run(["umount",str(state)],check=True)


@pytest.mark.parametrize("cut",["before-directory","after-directory","before-record-rename","during-import"])
def test_abandon_unwanted_initial_open_without_recopy(make,cut,monkeypatch):
    f=make();execution=execution_grant(f)
    # This lane exercises storage with the actual approved grant and no jobs.
    # Use actual PID1 cancellation/absence checks in the PID1 fixture.
    execution.store.quiet=lambda *_:True
    orig=s.snapshot
    def no_copy(*args,**kwargs):pytest.fail("unwanted compiler import repeated")
    if cut=="after-directory":
        f.path.parent.mkdir(mode=0o700);f.path.mkdir(mode=0o700)
    elif cut=="before-record-rename":
        f.path.parent.mkdir(mode=0o700);f.path.mkdir(mode=0o700)
        p=f.path/"record.json.partial.pending";p.write_bytes(b"{");p.chmod(0o600)
    elif cut=="during-import":
        def interrupted(source,target,*args,**kwargs):
            target.mkdir(mode=0o755)
            (target/"partial").write_bytes(b"partial")
            raise OSError("interrupted import")
        monkeypatch.setattr(s,"snapshot",interrupted)
        with pytest.raises(OSError,match="interrupted import"):
            execution.store.call(f.project,f.open,s.digest(f.open),_peer=(0,0))
        assert f.record()["state"]=="opening"
    monkeypatch.setattr(s,"snapshot",no_copy)
    release=dict(operation="release",root_id=f.rid,reason="abandoned")
    receipt=execution.store.call(f.project,release,s.digest(release),_peer=(0,0))
    assert receipt["state"]=="released"
    assert execution.store.call(f.project,release,s.digest(release),_peer=(0,0))==receipt
    assert execution.store.status(f.project,f.open,s.digest(f.open),_peer=(0,0))["state"]=="unresolved"
    assert f.record()["binding"]==f.open and f.record()["io"] is None
    assert not f.root.exists() and rows(f.source,True)==f.original
    with pytest.raises(SystemdBackendError):
        execution.store.call(f.project,f.open,s.digest(f.open),_peer=(0,0))


def test_unpublished_foreign_footprint_refused(make):
    f=make();execution=execution_grant(f)
    f.path.parent.mkdir(mode=0o700);f.path.mkdir(mode=0o700)
    (f.path/"unknown").mkdir()
    release=dict(operation="release",root_id=f.rid,reason="abandoned")
    with pytest.raises(SystemdBackendError,match="unrecognized unpublished"):
        execution.store.call(f.project,release,s.digest(release),_peer=(0,0))
    assert (f.path/"unknown").is_dir() and not (f.path/"record.json").exists()
