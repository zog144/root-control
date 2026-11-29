"""Synthetic source regression for one explicit historical abandonment."""
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from zog.root_control.build import BuildBackend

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
    monkeypatch.setattr(v, "Project", lambda p: SimpleNamespace(
        path=p, state_dir=state, lock_file=lock,
        require_state_allowed=lambda: None, _validate_controller_state=lambda: None))
    systemd = SimpleNamespace(_project=lambda p: (p, p.name, "zog-" + p.name + "-"))
    backend = BuildBackend(systemd, tmp_path / "protected")
    jid, rid = "a"*32, "b"*32
    path = backend.resource_path(project, rid)
    (path / "jobs").mkdir(parents=True)
    (path / "root").mkdir()
    (path / "root" / "payload").write_bytes(b"disposable import")
    output = state / "image-build" / "attempts" / "output"
    output.mkdir(parents=True)
    (output / "result").write_bytes(b"unverified output")
    prefix = "zog-project-build" + jid
    request = {"build_root_id": rid, "command": ["cc"]}
    intent = {"source_directory": str(output.parent / "source"),
              "output_directory": str(output)}
    common = dict(job_id=jid, request=request, unit_name=prefix + ".service",
                  slice_name=prefix + ".slice", process_cleanup_complete=True)
    records = {
        "job": dict(common, schema=1, entity="job:" + jid,
                    state="completed", outcome="unknown", cancel_requested=True,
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
        file.write_text(json.dumps(records[name]))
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
                           raw=raw, records=records, output=output,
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
    assert receipt["state"] == "released" and receipt["original"] == f.records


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
                                     "registration-released", "resource", "receipt"])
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
        original_remove(path,*a,**kw)
        if path == f.path/"root":
            raise OSError("injected after imported root removal")
    with monkeypatch.context() as m:
        m.setattr(v,"replace_json",replace)
        if boundary == "root-removed":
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
    with pytest.raises((v.AbandonmentHold,OSError,KeyError)):
        invoke(f)
    assert not f.marker.exists()
    assert (f.path/"root"/"payload").exists()
    assert (f.output/"result").exists()
