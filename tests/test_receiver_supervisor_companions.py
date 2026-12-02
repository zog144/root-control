"""Exact companion interoperation. Disposable root fixtures, never live issuer data."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import uuid

import pytest

if os.environ.get("ZOG_TEST_RECEIVER_COMPANIONS") != "1":
    pytest.skip("dedicated exact companion root fixture lane", allow_module_level=True)
assert os.geteuid() == 0
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load("receiver_supervisor", ROOT/"tools/launch_issuer_receiver_runtime.py")
capsule = load("selected_capsule_fixture",
               ROOT/"companions/host-install/tests/test_issuer_receiver_capsule.py")
migration = load("selected_migration_fixture",
                 ROOT/"companions/host-install-migration/tests/test_issuer_record_migration.py")
target = migration.target
from zog.root_control import issuer_receiver_scope as scope
from zog.root_control import issuer_credentials as credentials
from zog.host_identify import credential_delivery as cd
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@pytest.mark.parametrize("relocate", [False, True])
def test_actual_pinned_verifier_report_through_launcher(relocate, monkeypatch):
    path = ROOT/"companions/host-install/tools/verify_issuer_receiver_capsule.py"
    raw = path.read_bytes()
    with tempfile.TemporaryDirectory(dir="/root", prefix="zog-supervisor-capsule-") as tmp:
        root = Path(tmp)
        manifest = capsule.fixture(root, relocate=relocate)
        data = v.canonical(manifest)
        monkeypatch.setattr(v, "CAPSULE", root)
        report = v.verifier(raw, dict(verifier_sha256=v.digest(raw),
                                     manifest_sha256=v.digest(data)), data)
        assert report["schema"] == (v.CAPSULE_V2 if relocate else v.CAPSULE_SCHEMA)
        assert report["wheel_count"] == (6 if relocate else 5)
        assert report["production_activation_authorized"] is False


def test_exact_successor_verifier_selection_through_launcher(monkeypatch):
    path=ROOT/"companions/host-install-successor/tools/verify_issuer_receiver_successor_capsule.py"
    raw=path.read_bytes()
    successor=load("selected_successor_verifier",path)
    assert v.digest(raw)==v.SUCCESSOR_VERIFIER_SHA256
    for relative,expected in successor.CRITICAL.items():
        assert v.digest((ROOT/"src"/relative).read_bytes())==expected
    assert len(successor.EXACT_WHEEL_SHA256)==25
    assert successor.SOURCE["root-control"]==v.SUCCESSOR_SOURCE
    monkeypatch.setattr(v,"CAPSULE",Path("/must-not-open"))
    manifest=dict(schema=v.CAPSULE_V2,source_revisions=successor.SOURCE,
        dependency_resolution_sha256=successor.EXACT_RESOLUTION_SHA256,
        relocation_receipt_sha256=v.RELOCATION_RECEIPT,
        interpreter=successor.INTERPRETER,import_paths=v.PATHS,wheels=[],files={})
    for change in ({"source_revisions":{"root-control":"7cea0733"}},
                   {"dependency_resolution_sha256":"0"*64},{"schema":v.CAPSULE_SCHEMA}):
        changed=dict(manifest,**change)
        if changed["schema"]==v.CAPSULE_SCHEMA:changed.pop("relocation_receipt_sha256")
        data=v.canonical(changed)
        with pytest.raises(ValueError,match="selection differs"):
            v.verifier(raw,dict(verifier_sha256=v.SUCCESSOR_VERIFIER_SHA256,
                               manifest_sha256=v.digest(data)),data)
    data=v.canonical(manifest)
    with pytest.raises(v.Hold,match="verifier source differs"):
        v.verifier(raw,dict(verifier_sha256=v.VERIFIER_SHA256,
                            manifest_sha256=v.digest(data)),data)
    old=(ROOT/"companions/host-install/tools/verify_issuer_receiver_capsule.py").read_bytes()
    with pytest.raises(v.Hold,match="verifier source differs"):
        v.verifier(old,dict(verifier_sha256=v.SUCCESSOR_VERIFIER_SHA256,
                            manifest_sha256=v.digest(data)),data)
    with pytest.raises(ValueError,match="selection differs"):
        v.verifier(old,dict(verifier_sha256=v.VERIFIER_SHA256,
                            manifest_sha256=v.digest(data)),data)


@pytest.fixture
def migrated(target, monkeypatch):
    t = target
    monkeypatch.setattr(scope, "AUTH_ROOT", t.authority)
    monkeypatch.setattr(credentials, "AUTH_ROOT", t.authority)
    runtime = t.root/"runtime"
    runtime.mkdir(mode=0o700)
    bindings = runtime/"migrations"; bindings.mkdir(mode=0o700)
    (runtime/"operations").mkdir(mode=0o700)
    journals = t.root/"journals"; journals.mkdir(mode=0o700)
    # Installer fixture retains open journal fd across its directory rename.
    t.journal.rename(journals/t.k)
    t.journal = journals/t.k
    monkeypatch.setattr(v, "MIGRATION_BINDINGS", bindings)
    monkeypatch.setattr(v, "MIGRATION_JOURNALS", journals)
    monkeypatch.setattr(v, "APPROVAL", runtime/"approval.json")
    monkeypatch.setattr(scope, "RUNTIME", runtime)
    migration.put(v.APPROVAL, b"synthetic approved runtime")
    binding = dict(schema=v.MIGRATION_BINDING_SCHEMA,plan=t.plan,
                   plan_sha256=migration.digest(t.plan),
                   journal_identity=migration.m.inode(t.journal.stat()))
    migration.put(bindings/(t.k+".json"),v.canonical(binding))
    # Retain original descriptor across the real migration.
    fd = os.open(t.old["provision_lock"],os.O_RDWR)
    try:
        with pytest.raises((v.Hold,OSError)):
            v.verify_committed_migration(str(t.project),scope)
        assert t.run()["status"]=="per-project-epoch-committed"
        migration.check_side(t,"new")
        yield t, fd, binding
    finally:
        os.close(fd)


def selection(t, operation):
    a = dict(schema=scope.SCHEMA,operation=operation,operation_id=str(uuid.uuid4()),
             project=str(t.project), **{k:t.plan[k] for k in
                 ("host_id","installation_id","state_volume_id")},
             host_fingerprint="a"*64, grant_id="b"*32,storage_id="c"*32,
             uid=12345,gid=12345,profile_sha256="d"*64,authorization_sha256="e"*64,
             runtime_approval_sha256=v.digest(v.APPROVAL.read_bytes()),
             request_id=None if operation=="receive" else t.operation["request"]["request_id"],
             identities={})
    p=scope.paths(a)
    p["dns"].mkdir(parents=True,mode=0o700,exist_ok=True)
    os.chown(p["dns"],a["uid"],a["gid"])
    a["identities"]={k:scope.inode_identity(path.lstat()) for k,path in p.items()}
    migration.put(scope.selection_path(t.project),scope.canonical(a))
    return a


@pytest.mark.parametrize("operation",["receive","cancel","recover"])
def test_supervisor_requires_actual_committed_epoch_before_mount_stage(migrated,monkeypatch,operation):
    t,fd,binding=migrated
    a=selection(t,operation)
    calls=[]
    monkeypatch.setattr(v,"_apply_writable_mounts",lambda *args: calls.append("mount") or ("fixture",))
    assert v.apply_writable_mounts(-1,a,scope)==("fixture",)
    assert calls==["mount"]
    calls.clear()
    # Runtime ledger/installed receipt may legitimately advance; never
    # rerun migration's historical byte comparisons at each operation.
    migration.put(t.new["ledger"],b'{"advanced":true}')
    assert v.apply_writable_mounts(-1,a,scope)==("fixture",)
    calls.clear()
    (t.journal/"epoch.json").unlink()
    with pytest.raises((v.Hold,OSError)):
        v.apply_writable_mounts(-1,a,scope)
    assert calls==[]


@pytest.mark.parametrize("fault",["wrong-plan","rollback","rollback-intent","destination",
                                  "legacy-lock","replaced-lock","foreign-host","changed-binding"])
def test_supervisor_refuses_wrong_epoch_before_any_mount(migrated,monkeypatch,fault):
    t,fd,binding=migrated
    a=selection(t,"receive")
    path=v.MIGRATION_BINDINGS/(t.k+".json")
    if fault=="wrong-plan":
        binding["plan_sha256"]="f"*64
        migration.put(path,v.canonical(binding))
    elif fault in ("rollback","rollback-intent"):
        migration.put(t.journal/(fault+".json"),b"{}")
    elif fault=="destination":
        migration.put(t.journal/"destinations.json",b"{}")
    elif fault=="legacy-lock":
        migration.put(t.old["provision_lock"],b"second lock")
    elif fault=="replaced-lock":
        t.new["provision_lock"].rename(t.root/"retained-lock")
        migration.put(t.new["provision_lock"],b"new lock")
    elif fault=="foreign-host":
        a["host_id"]=str(uuid.uuid4())
        migration.put(scope.selection_path(t.project),scope.canonical(a))
    else:
        binding["journal_identity"]["ino"]+=1
        migration.put(path,v.canonical(binding))
    monkeypatch.setattr(v,"_apply_writable_mounts",
                        lambda *args:pytest.fail("mount reached on uncertain epoch"))
    with pytest.raises((v.Hold,OSError)):
        v.apply_writable_mounts(-1,a,scope)


def test_epoch_rechecked_after_mount_stage(migrated,monkeypatch):
    t,fd,binding=migrated
    a=selection(t,"receive")
    def change(*args):
        migration.put(t.journal/"rollback-intent.json",b"{}")
        return ("fixture",)
    monkeypatch.setattr(v,"_apply_writable_mounts",change)
    with pytest.raises(v.Hold):
        v.apply_writable_mounts(-1,a,scope)


@pytest.mark.parametrize("change",["replace","revoke"])
def test_authority_writer_and_receiver_contend_on_original_migrated_inode(migrated,change):
    import fcntl
    from types import SimpleNamespace
    t,fd,binding=migrated
    p=SimpleNamespace(path=t.project)
    authority=t.authority/(t.k+".credential-authorization.json")
    key=Ed25519PrivateKey.generate()
    original=t.authorization
    migration.put(authority,cd.canonical(cd.sign_authorization(original,key)))
    old=authority.read_bytes()
    # Existing receiver provision critical section denies writer entry.
    with credentials._locked(p):
        with pytest.raises(BlockingIOError):
            with v.authority_writer_guard([str(t.project)],scope):
                pytest.fail("writer entered receiver commit window")
        assert authority.read_bytes()==old
    # An independent process attempting the *original pre-migration fd*
    # lock observes contention while the authority writer holds the new name.
    with v.authority_writer_guard([str(t.project)],scope):
        assert os.fstat(fd).st_ino==t.new["provision_lock"].stat().st_ino
        pid=os.fork()
        if pid==0:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                os._exit(0)
            os._exit(1)
        _,status=os.waitpid(pid,0)
        assert os.waitstatus_to_exitcode(status)==0
        changed=dict(original,revision=original["revision"]+1)
        if change=="revoke":
            changed.update(status="revoked",revoked_at=t.operation["request"]["created_at"])
        temporary=authority.with_suffix(".pending")
        migration.put(temporary,cd.canonical(cd.sign_authorization(changed,key)))
        with temporary.open("rb") as stream:
            os.fsync(stream.fileno())
        os.replace(temporary,authority)
        directory=os.open(authority.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    assert authority.read_bytes()!=old
    with credentials._locked(p):
        assert cd.verify_authorization(json.loads(authority.read_bytes()),key.public_key(),
            expected_issuer=original["issuer"],expected_binding=cd.binding(original),
            now=t.operation["request"]["created_at"])==changed
    migration.check_side(t,"new")
