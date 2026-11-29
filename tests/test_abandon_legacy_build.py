"""Synthetic source regression for one explicit historical abandonment."""
import base64
import importlib.util
import socket
import stat
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from zog.root_control.build import BuildBackend
from zog.box_control.project import Project
from zog.box_control.errors import ConfigurationError
from zog.box_control.locking import ProjectLock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("abandon_legacy_build", ROOT /
    "tools/abandon_legacy_build.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    # Exercise actual file/lock/barrier mechanics, but not real Host
    # identity, admission, systemd, or maintenance fencing.
    monkeypatch.setattr(v, "require_root", lambda: None)
    monkeypatch.setattr(v, "host_machine_id", lambda: "c"*32)
    monkeypatch.setattr(v, "check_offline", lambda a: None)
    monkeypatch.setattr(v, "verify_no_writer", lambda *a: None)
    monkeypatch.setattr(v, "trusted_directory", lambda *a: None)
    project = tmp_path / "project"
    state = project / "state"
    for name in ("build-job", "build-resource"):
        (state / name).mkdir(parents=True)
    lock = state / "box-control.lock"
    lock.touch(mode=0o600)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    systemd = SimpleNamespace(_project=lambda p: (p, p.name, "zog-" + p.name + "-"))
    backend = BuildBackend(systemd, tmp_path / "protected")
    request_id = "r1-1234-" + "a"*32 + "-" + "b"*64
    jid, rid = v.digest(request_id.encode())[:32], "b"*32
    path = backend.resource_path(project, rid)
    (path / "jobs").mkdir(parents=True)
    (path / "root").mkdir()
    (path / "root" / "payload").write_bytes(b"disposable import")
    output = state / "image-build" / "attempts" / "output"
    output.mkdir(parents=True)
    (output / "result").write_bytes(b"unverified output")
    prefix = "zog-project-build" + jid
    request = dict(build_root_id=rid, source_workspace_id=rid+"-source",
                   output_workspace_id=rid+"-output", command=["cc"],
                   environment={"PATH":"/usr/bin"}, working_directory="/build",
                   execution_user_id=1000, execution_group_id=1000,
                   startup_timeout_seconds=30, execution_timeout_seconds=60,
                   termination_grace_seconds=5, resource_limits={
                       "thread-count-maximum":4, "memory-maximum-bytes":1048576},
                   read_only_root=True, network_access=False)
    intent = {"prepared_root":str(output.parent/"prepared"),
              "input_manifest_id":"historical-fixture",
              "source_directory": str(output.parent / "source"),
              "output_directory": str(output)}
    common = dict(job_id=jid, request=request, unit_name=prefix + ".service",
                  slice_name=prefix + ".slice", process_cleanup_complete=True,
                  resolved_executable="/usr/bin/cc")
    records = {
        "job": dict(common, schema=1, entity="job:" + jid,
                    request_id=request_id, runtime_id="build-"+jid,
                    error="attempted build unit absent; original outcome unknown",
                    journal_reference=None, state="completed", outcome="unknown", cancel_requested=True,
                    resources_released=False, completed_at=123,
                    exit_code=None, signal=None, boot_id="old-boot",
                    invocation_id="old-invocation"),
        "resource": dict(schema=1, entity="resource:" + rid, resource_id=rid,
                         intent=intent, state="ready"),
        "privileged_job": dict(common, start_attempted=True),
        "registration": dict(schema=1, resource_id=rid, intent=intent, state="ready"),
    }
    paths = dict(job=state/"build-job"/(jid+".json"),
                 resource=state/"build-resource"/(rid+".json"),
                 privileged_job=path/"jobs"/(jid+".json"),
                 registration=path/"registration.json")
    for name, file in paths.items():
        file.write_bytes(v.serialized(records[name]))
        file.chmod(0o600)
    approval = dict(schema=v.SCHEMA, operation="abandon-unknown-retain-records",
        project=str(project), job_id=jid, resource_id=rid,
        expected_sha256={key:v.digest(file.read_bytes()) for key,file in paths.items()},
        original_boot_id="old-boot", original_invocation_id="old-invocation",
        authorization_reference="disposable source test only",
        host_machine_id="c"*32, project_identity=v.inode_identity(project),
        store_identity=v.inode_identity(path.parent),
        quiesced_units=["root-control.service"], controller_sockets=["/run/zog/root-control.sock"])
    raw = lambda: json.dumps(approval).encode()
    return SimpleNamespace(backend=backend, paths=paths, path=path, approval=approval,
                           raw=raw, records=records, output=output, project=Project(project),
                           originals={k:p.read_bytes() for k,p in paths.items()},
                           marker=path.with_name(rid+".abandonment.json"))


def invoke(f):
    return v.abandon(f.raw(), backend=f.backend)


def assert_released(f):
    job = json.loads(f.paths["job"].read_text())
    assert job == dict(f.records["job"], resources_released=True)
    assert json.loads(f.paths["privileged_job"].read_text()) == f.records["privileged_job"]
    assert json.loads(f.paths["registration"].read_text()) == dict(f.records["registration"], state="released")
    resource = json.loads(f.paths["resource"].read_text())
    assert resource["state"] == "released"
    assert not (f.path/"root").exists()
    assert (f.output/"result").read_bytes() == b"unverified output"
    receipt = json.loads(f.marker.read_text())
    assert receipt["state"] == "released"
    assert {k:base64.b64decode(x) for k,x in receipt["original_bytes"].items()} == f.originals
    assert f.paths["privileged_job"].read_bytes() == f.originals["privileged_job"]


def test_exact_abandonment_and_idempotence(fixture):
    result = invoke(fixture)
    assert result["outcome"] == "unknown"
    assert result["producer_output_accepted"] is False
    assert_released(fixture)
    before = {k: p.read_bytes() for k,p in fixture.paths.items()}
    receipt = fixture.marker.read_bytes()
    assert invoke(fixture) == result
    assert {k:p.read_bytes() for k,p in fixture.paths.items()} == before
    assert fixture.marker.read_bytes() == receipt


@pytest.mark.parametrize("boundary", ["intent", "job", "releasing", "root-removed",
                                     "registration-released", "resource", "receipt", "partial-rmtree"])
def test_interruption_recovers_exact_record(fixture, monkeypatch, boundary):
    f = fixture
    original_replace = v.replace_json
    original_remove = v.shutil.rmtree
    def replace(path, value):
        original_replace(path, value)
        if ((boundary == "intent" and path == f.marker and value["state"] == "intent")
                or (boundary == "job" and path == f.paths["job"])
                or (boundary == "releasing" and path == f.paths["registration"] and value["state"] == "releasing")
                or (boundary == "registration-released" and path == f.paths["registration"] and value["state"] == "released")
                or (boundary == "resource" and path == f.paths["resource"])
                or (boundary == "receipt" and path == f.marker and value["state"] == "released")):
            raise OSError("injected after rename")
    def remove(path, *a, **kw):
        if boundary == "partial-rmtree" and path == f.path/"root":
            (path/"payload").unlink()
            raise OSError("injected partial imported root removal")
        original_remove(path,*a,**kw)
        if path == f.path/"root":
            raise OSError("injected after imported root removal")
    with monkeypatch.context() as m:
        m.setattr(v,"replace_json",replace)
        if boundary in ("root-removed", "partial-rmtree"):
            # Preserve stdlib safe-rmtree feature marker.
            remove.avoids_symlink_attacks = True
            m.setattr(v.shutil,"rmtree",remove)
        with pytest.raises(OSError, match="injected"):
            invoke(f)
    assert json.loads(f.paths["job"].read_text())["outcome"] == "unknown"
    invoke(f)
    assert_released(f)


@pytest.mark.parametrize("fault", ["changed", "known-outcome", "unfinished",
                                   "wrong-invocation", "v2", "other-job", "symlink",
                                   "recovery-marker", "writer", "foreign-host", "wrong-store"])
def test_refusal_preserves_evidence(fixture, monkeypatch, fault):
    f = fixture
    if fault in ("known-outcome", "unfinished", "v2"):
        record = dict(f.records["job"])
        if fault == "known-outcome": record["outcome"]="success"
        elif fault == "unfinished": record["process_cleanup_complete"]=False
        else: record["execution_contract"]="zog-build-inherited-peer-v2"
        f.paths["job"].write_text(json.dumps(record))
        f.approval["expected_sha256"]["job"]=v.digest(f.paths["job"].read_bytes())
    elif fault == "changed":
        f.paths["job"].write_text("{}")
    elif fault == "foreign-host":
        f.approval["host_machine_id"]="d"*32
    elif fault == "wrong-store":
        f.approval["store_identity"]["inode"] += 1
    elif fault == "wrong-invocation":
        f.approval["original_invocation_id"]="foreign"
    elif fault == "other-job":
        (f.paths["privileged_job"].parent/"other.json").write_text("{}")
    elif fault == "symlink":
        f.paths["registration"].unlink()
        f.paths["registration"].symlink_to(f.paths["resource"])
    elif fault == "recovery-marker":
        (f.paths["resource"].parent.parent/"mutation-incomplete.json").write_text("{}")
    else:
        def held(*a):
            raise v.AbandonmentHold("writer")
        monkeypatch.setattr(v,"verify_no_writer",held)
    with pytest.raises((v.AbandonmentHold,OSError,KeyError,ConfigurationError)):
        invoke(f)
    assert not f.marker.exists()
    assert (f.path/"root"/"payload").exists()
    assert (f.output/"result").exists()


@pytest.mark.parametrize("name", v.RECOVERY_MARKERS)
@pytest.mark.parametrize("pending", [False, True])
def test_actual_project_admission_rejects_recovery_marker(fixture, name, pending):
    f = fixture
    marker = f.project.state_dir / (name + ".interrupted.pending" if pending else name)
    marker.write_bytes(b"unresolved evidence")
    f.project._validate_controller_state()
    with pytest.raises(v.AbandonmentHold, match="recovery marker"):
        invoke(f)
    assert marker.read_bytes() == b"unresolved evidence"
    assert not f.marker.exists()
    assert all(p.read_bytes() == f.originals[k] for k,p in f.paths.items())


def interrupt_after_intent(f, monkeypatch):
    original = v.replace_json
    def replace(path, value):
        original(path, value)
        if path == f.marker:
            raise OSError("lost intent acknowledgement")
    with monkeypatch.context() as m:
        m.setattr(v,"replace_json",replace)
        with pytest.raises(OSError, match="lost intent"):
            invoke(f)


@pytest.mark.parametrize("key", v.FILES)
@pytest.mark.parametrize("completed", [False, True])
def test_retry_refuses_equivalent_json_rewrites(fixture, monkeypatch, key, completed):
    f = fixture
    if completed:
        invoke(f)
    else:
        interrupt_after_intent(f, monkeypatch)
    path = f.paths[key]
    original = path.read_bytes()
    path.write_bytes(original + b" \n")
    assert json.loads(original) == json.loads(path.read_bytes())
    before = {k:p.read_bytes() for k,p in f.paths.items()}
    receipt = f.marker.read_bytes()
    with pytest.raises(v.AbandonmentHold, match="record bytes changed"):
        invoke(f)
    assert {k:p.read_bytes() for k,p in f.paths.items()} == before
    assert f.marker.read_bytes() == receipt


def test_retry_rejects_rewritten_original_snapshot(fixture, monkeypatch):
    f = fixture
    interrupt_after_intent(f, monkeypatch)
    record = json.loads(f.marker.read_bytes())
    record["original_bytes"]["job"] = base64.b64encode(f.originals["job"] + b" ").decode()
    f.marker.write_bytes(v.serialized(record))
    with pytest.raises(v.AbandonmentHold, match="snapshot digest differs"):
        invoke(f)
    assert (f.path/"root"/"payload").exists()


@pytest.mark.parametrize("key", ["job", "resource", "registration", "intent"])
def test_pre_rename_pending_evidence_holds(fixture, monkeypatch, key):
    f = fixture
    if key != "intent":
        interrupt_after_intent(f, monkeypatch)
    target = f.marker if key == "intent" else f.paths[key]
    pending = target.with_name(target.name + ".interrupted.pending")
    pending.write_bytes(b"retained pre-rename evidence")
    before = {k:p.read_bytes() for k,p in f.paths.items()}
    with pytest.raises(v.AbandonmentHold):
        invoke(f)
    assert pending.read_bytes() == b"retained pre-rename evidence"
    assert {k:p.read_bytes() for k,p in f.paths.items()} == before
    assert (f.path/"root"/"payload").exists()


@pytest.mark.parametrize("field,value", [("request_id","r1-1234-"+"e"*32+"-"+"f"*64),
                                       ("runtime_id","build-"+"f"*32)])
def test_historical_identity_binding(fixture, field, value):
    f = fixture
    record = dict(f.records["job"], **{field:value})
    f.paths["job"].write_bytes(v.serialized(record))
    f.approval["expected_sha256"]["job"] = v.digest(f.paths["job"].read_bytes())
    with pytest.raises(v.AbandonmentHold, match="request or runtime identity"):
        invoke(f)
    assert not f.marker.exists()


def test_busy_real_project_lock(fixture):
    f = fixture
    with ProjectLock(f.project.lock_file):
        with pytest.raises(BlockingIOError):
            invoke(f)
    assert not f.marker.exists()


def test_setgid_wrong_group_rejected(fixture, monkeypatch):
    f = fixture
    target = f.paths["job"].parent
    original = Path.lstat
    def lstat(path):
        info = original(path)
        if path == target:
            fields = list(info)
            fields[0] |= stat.S_ISGID
            fields[5] = os.getegid()+1
            return os.stat_result(fields)
        return info
    monkeypatch.setattr(Path,"lstat",lstat)
    with pytest.raises(v.AbandonmentHold, match="record group"):
        invoke(f)
    assert not f.marker.exists()


def test_actual_offline_checks_refuse_active_service_and_bound_socket(tmp_path, monkeypatch):
    approval = dict(quiesced_units=["root-control.service"], controller_sockets=[])
    monkeypatch.setattr(v.subprocess,"run",lambda *a,**kw:SimpleNamespace(
        stdout="LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=1\nControlPID=0\n"))
    with pytest.raises(v.AbandonmentHold, match="not stopped"):
        v.check_offline(approval)
    monkeypatch.setattr(v.subprocess,"run",lambda *a,**kw:SimpleNamespace(
        stdout="LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlPID=0\n"))
    name = "\0zog-abandonment-test-"+str(os.getpid())
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(name)
        approval["controller_sockets"] = ["@"+name[1:]]
        with pytest.raises(v.AbandonmentHold, match="socket remains bound"):
            v.check_offline(approval)


def test_queued_job_refused(tmp_path, monkeypatch):
    unit = "zog-project-build"+"a"*32+".service"
    backend = SimpleNamespace(systemd=SimpleNamespace(observe=lambda **kw: {"exists":False}))
    monkeypatch.setattr(v.os,"walk",lambda *a,**kw: iter(()))
    original = Path.is_file
    monkeypatch.setattr(Path,"is_file",lambda p: True if p==Path("/sys/fs/cgroup/cgroup.controllers") else original(p))
    monkeypatch.setattr(v.subprocess,"run",lambda *a,**kw:SimpleNamespace(stdout="42 "+unit+" start waiting\n"))
    with pytest.raises(v.AbandonmentHold, match="unit job queued"):
        v.verify_no_writer(backend, SimpleNamespace(path=tmp_path), (unit,))
