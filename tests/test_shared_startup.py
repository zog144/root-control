"""Protected startup and cancellation recovery; actual disposable PID1 checks."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path

import pytest
from zog.root_control import shared_compilation as s
from zog.root_control.shared_startup import configured_daemon
from zog.root_control.systemd import SystemdBackendError

spec=importlib.util.spec_from_file_location("shared_startup_storage_fixture",Path(__file__).with_name("test_shared_compilation.py"))
fixture=importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
make=fixture.make

pytestmark=pytest.mark.skipif(os.geteuid()!=0 or os.getegid()!=0,reason="actual root protected startup fixture")


def config_path(f,mode):
    p=f.store.parent/"startup.json"
    fixture.save(p,dict(schema="zog-shared-startup-v1",mode=mode));p.chmod(0o600)
    return p


def test_isolated_default_and_fail_closed_downgrade(make):
    f=make()
    base=f.store.parent
    args=dict(config=base/"missing.json",store=base/"not-installed",approvals=base/"not-approved")
    with configured_daemon(base/"socket",**args) as daemon:
        assert daemon.shared is None and daemon.handle({"operation":"ping"})=={"ok":True}
    with pytest.raises(SystemdBackendError,match="startup configuration absent"):
        with configured_daemon(base/"socket",**dict(args,store=f.store)):pytest.fail("downgrade accepted")


def test_protected_startup_configuration_and_exclusive_lease(make):
    f=make();execution=fixture.execution_grant(f);base=f.store.parent
    p=config_path(f,"recovery")
    args=dict(config=p,store=f.store,approvals=execution.approvals,
              systemd_backend=execution.systemd,ordinary_directory=execution.ordinary.directory)
    p.chmod(0o644)
    with pytest.raises(SystemdBackendError,match="0600"):
        with configured_daemon(base/"socket",**args):pytest.fail("unprotected config accepted")
    p.chmod(0o600)
    with configured_daemon(base/"socket",**args) as daemon:
        assert daemon.shared.mode=="recovery"
        with pytest.raises(BlockingIOError):
            with configured_daemon(base/"second",**args):pytest.fail("duplicate daemon lease")
        envelope=dict(operation="shared_compilation_capabilities",project_root=str(f.project),shared_contract=s.CONTRACT)
        with pytest.raises(SystemdBackendError,match="capability not yet accepted"):
            daemon.handle(envelope,peer=(0,0))
        with pytest.raises(SystemdBackendError,match="refuses new execution"):
            daemon.handle(dict(envelope,operation="shared_compilation_call",request=f.open,request_id=s.digest(f.open)),peer=(0,0))
        assert daemon.handle({"operation":"ping"})=={"ok":True}
    config_path(f,"enabled")
    with pytest.raises(SystemdBackendError,match="running journal broker"):
        with configured_daemon(base/"socket",**args):pytest.fail("enabled without broker")


@pytest.mark.parametrize("phase",["no-prepare","side-only","prepared","anchored"])
def test_unstarted_cancellation_actual_privileged_recovery(make,phase,monkeypatch):
    f=make();execution=fixture.execution_grant(f)
    def rpc(op,**kw):
        req=dict(operation=op,project_root=str(f.project),shared_contract=s.CONTRACT,**kw)
        with execution.guard(req):return execution.dispatch(req,peer=(0,0))
    def call(req,peer=(0,0)):
        return rpc("shared_compilation_call",request=req,request_id=s.digest(req))
    f.call=call
    call(f.open)
    p,w,_inputs=f.workspace("alpha")
    key=s.digest(w);wid=key[:32];rid=f.rid
    request_id="r1-123-"+"c"*32+"-"+"a"*64
    jid=hashlib.sha256(request_id.encode()).hexdigest()[:32]
    common=dict(root_id=rid,workspace_id=wid,workspace_request=key,job_id=jid,request_id=request_id)
    cmd=dict(build_root_id=rid,source_workspace_id=wid+"-source",output_workspace_id=wid+"-output",
             command=["/usr/bin/compiler"],environment={"PATH":"/usr/bin"},
             working_directory="/image-build/source",startup_timeout_seconds=10,execution_timeout_seconds=10,
             termination_grace_seconds=3,resource_limits={"thread-count-maximum":32,
             "memory-maximum-bytes":128*1024*1024},read_only_root=True,network_access=False)
    (f.root/"usr/bin/compiler").chmod(0o555)  # fixture file, never actually execute it
    sidepath=execution._side(f.path,jid)
    if phase=="side-only":
        from zog.root_control.shared_execution import SharedFiniteBackend
        with monkeypatch.context() as m:
            m.setattr(SharedFiniteBackend,"prepare",lambda *_a,**_k: (_ for _ in ()).throw(OSError("cut before ordinary prepare")))
            with pytest.raises(OSError,match="cut before ordinary prepare"):
                rpc("shared_build_prepare",**common,request=cmd)
    elif phase in ("prepared","anchored"):
        rpc("shared_build_prepare",**common,request=cmd)
        if phase=="anchored":
            # Simulate the exact durable cut after descriptor bind but before
            # the ordinary backend records start_attempted. No PID1 start.
            with execution.store._locked(f.project,rid) as path:
                record=execution.store._read_record(path)
                side=json.loads(sidepath.read_text())
                execution._ensure_anchors(f.project,path,record,record["workspace"],jid,side,sidepath,(0,0))
    rpc("shared_build_cancel",**common,expected_invocation_id=None)
    assert rpc("shared_build_cancel",**common,expected_invocation_id=None) is None
    obs=rpc("shared_build_observe",**common)
    assert obs["cancelled_before_start"] and obs["process_cleanup_complete"]
    assert obs["preparation_absent"] is (phase in ("no-prepare","side-only"))
    assert obs["start_attempted"] is False and obs["terminal"]["success"] is False
    assert rpc("shared_build_cleanup",**common) is True
    for op in ("prepare","start"):
        with pytest.raises(SystemdBackendError):
            rpc("shared_build_"+op,**common,request=cmd)
    call(dict(operation="workspace-release",root_id=rid,package="alpha",workspace_request=key))
    release=dict(operation="release",root_id=rid,reason="abandoned")
    assert call(release)["state"]=="released"
    status=rpc("shared_compilation_root_status",root_id=rid)
    assert status["cleanup_verified"] and status["footprint_absent"]
    assert status["jobs"][0]["resources_released"] is True
    assert rpc("shared_build_observe",**common)==obs
    live=next(execution.approvals.glob("*.json"))
    execution.retired_approvals.mkdir(mode=0o700)
    live.rename(execution.retired_approvals/live.name)
    assert rpc("shared_compilation_root_status",root_id=rid)==status
    assert rows_unchanged(f)


def rows_unchanged(f):
    return fixture.rows(f.source,True)==f.original


def test_reclaim_requires_released_tombstone_and_preserves_history(make):
    import shutil
    f=make();execution=fixture.execution_grant(f)
    def rpc(op,**kw):
        req=dict(operation=op,project_root=str(f.project),shared_contract=s.CONTRACT,**kw)
        with execution.guard(req):return execution.dispatch(req,peer=(0,0))
    before=rpc("shared_compilation_root_status",root_id=f.rid)
    assert before["state"]=="absent" and not before["cleanup_verified"] and not before["footprint_absent"]
    release=dict(operation="release",root_id=f.rid,reason="abandoned")
    result=rpc("shared_compilation_call",request=release,request_id=s.digest(release))
    assert result["state"]=="released"
    assert rpc("shared_compilation_root_status",root_id=f.rid)["cleanup_verified"]
    record=(f.path/"record.json").read_bytes()
    # The selected published generation is NOT disposable. Retained
    # lifecycle record and release proof survive removal of attempt bytes.
    attempt=f.project/"state/image-build/attempts"/f.attempt
    attempt.mkdir(parents=True)
    fixture.write(attempt/"disposable","bytes")
    shutil.rmtree(attempt)
    assert rpc("shared_compilation_root_status",root_id=f.rid)["footprint_absent"]
    assert (f.path/"record.json").read_bytes()==record
    assert rows_unchanged(f)
    with pytest.raises(SystemdBackendError):
        rpc("shared_compilation_call",request=f.open,request_id=s.digest(f.open))


def test_terminal_status_retired_grant_and_reboot(make,monkeypatch):
    from zog.root_control import shared_execution as e
    f=make();execution=fixture.execution_grant(f)
    def rpc(op,**kw):
        req=dict(operation=op,project_root=str(f.project),shared_contract=s.CONTRACT,**kw)
        with execution.guard(req):return execution.dispatch(req,peer=(0,0))
    def call(req):
        return rpc("shared_compilation_call",request=req,request_id=s.digest(req))
    def inspect():
        return rpc("shared_compilation_root_status",root_id=f.rid)
    live=next(execution.approvals.glob("*.json"))
    original=live.read_bytes()
    archive=execution.retired_approvals
    archive.mkdir(mode=0o700)
    old=archive/live.name
    # A historical grant alone cannot establish release.
    live.rename(old)
    with pytest.raises(OSError):inspect()
    with pytest.raises(OSError):call(f.open)
    old.rename(live)
    release=dict(operation="release",root_id=f.rid,reason="abandoned")
    assert call(release)["state"]=="released"
    recordpath=f.path/"record.json"
    raw=recordpath.read_bytes()
    assert s.digest(f.open) not in f.record()["receipts"]
    proof=inspect()
    assert proof["cleanup_verified"] and proof["jobs"]==[]
    live.rename(old)
    assert inspect()==proof
    # Model a reboot without altering the historical grant or release bytes.
    old_boot=e.boot_id()
    monkeypatch.setattr(e,"boot_id",lambda:"f"*32 if old_boot!="f"*32 else "e"*32)
    newer=dict(f.open,pipeline_id="e"*32,attempt_id="image-"+"f"*32)
    newer["root_id"]=s.digest(dict(pipeline=newer["pipeline_id"],attempt=newer["attempt_id"],contract=s.CONTRACT))[:32]
    fresh=execution.approvals/e.SharedExecution._grant_name(f.project,newer["root_id"])
    selected=dict(json.loads(original),selection=newer,
        project_backing=e.backing_identity(f.project,(0,0)),
        state_backing=e.backing_identity(f.project/"state",(0,0)))
    fixture.save(fresh,selected);fresh.chmod(0o600)
    assert execution.grant(f.project,(0,0),newer["root_id"])==selected
    assert inspect()==proof and inspect()==proof
    assert old.read_bytes()==original and recordpath.read_bytes()==raw
    with pytest.raises(OSError):call(release)
    with pytest.raises(OSError):call(f.open)
    with pytest.raises(SystemdBackendError,match="owner differs|inaccessible"):
        execution.root_status(f.project,f.rid,(1,1))
    # Missing archive, incomplete release and resource footprint each fail closed.
    old.rename(live)
    with pytest.raises(SystemdBackendError,match="backing changed"):call(f.open)
    assert inspect()==proof
    live.rename(old)
    old.unlink()
    with pytest.raises(SystemdBackendError,match="historical shared grant"):inspect()
    old.write_bytes(original);old.chmod(0o600)
    for patch in ({"pending":{"id":"a"*64}},{"receipts":{}},
                  {"project_identity":[0,0]}):
        record=json.loads(raw);record.update(patch)
        recordpath.write_text(json.dumps(record))
        with pytest.raises(SystemdBackendError):inspect()
        recordpath.write_bytes(raw)
    (f.path/"root").mkdir()
    with pytest.raises(SystemdBackendError,match="tree retained"):inspect()
    (f.path/"root").rmdir()
    grant=json.loads(original);grant["state_backing"]["inode"]=[0,0]
    old.write_text(json.dumps(grant))
    with pytest.raises(SystemdBackendError,match="historical Project or STATE"):inspect()
    old.write_bytes(original)
    assert inspect()==proof
    # A terminal cleanup proof does not consume or need the old compiler.
    # This is a disposable fixture, not a generation reclamation feature.
    f.source.rename(f.source.with_name("fixture-hidden-root"))
    assert inspect()==proof


def test_active_root_never_uses_archived_approval(make):
    f=make();execution=fixture.execution_grant(f)
    def rpc(op,**kw):
        req=dict(operation=op,project_root=str(f.project),shared_contract=s.CONTRACT,**kw)
        with execution.guard(req):return execution.dispatch(req,peer=(0,0))
    def call(req):
        return rpc("shared_compilation_call",request=req,request_id=s.digest(req))
    call(f.open)
    live=next(execution.approvals.glob("*.json"))
    execution.retired_approvals.mkdir(mode=0o700)
    old=execution.retired_approvals/live.name
    live.rename(old)
    before=(f.path/"record.json").read_bytes()
    with pytest.raises(OSError):rpc("shared_compilation_root_status",root_id=f.rid)
    with pytest.raises(OSError):call(dict(operation="release",root_id=f.rid,reason="abandoned"))
    assert (f.path/"record.json").read_bytes()==before and f.root.is_dir()
    # Dispose of the fixture by restoring its independently selected live grant.
    old.rename(live)
    assert call(dict(operation="release",root_id=f.rid,reason="abandoned"))["state"]=="released"
