"""Selected receiver operation policy; synthetic data only."""
import errno
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import uuid
from types import SimpleNamespace

import pytest

from zog.root_control import issuer_receiver_scope as s

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("launcher_scope", ROOT /
    "tools/launch_issuer_receiver_runtime.py")
launcher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(launcher)


def approval(tmp_path, operation):
    p = tmp_path/"project"
    return dict(schema=s.SCHEMA, operation=operation, operation_id=str(uuid.uuid4()),
        project=str(p), host_id=str(uuid.uuid4()), installation_id=str(uuid.uuid4()),
        state_volume_id=str(uuid.uuid4()), host_fingerprint="a"*64, grant_id="b"*32,
        storage_id="c"*32, uid=12345, gid=12345, profile_sha256="d"*64,
        authorization_sha256="e"*64, runtime_approval_sha256=s.digest(b"runtime"),
        request_id=None if operation=="receive" else str(uuid.uuid4()),
        identities={key:dict(dev=1,ino=i+1,uid=0,gid=0,mode=0o700)
                    for i,key in enumerate(s.IDENTITIES)})


@pytest.mark.parametrize("operation,expected", [
    ("receive", {"records","receipts","project_lock","dns"}),
    ("cancel", {"receipts","provision_lock","project_lock"}),
    ("recover", {"receipts","provision_lock","project_lock"}),
])
def test_closed_approval_and_exact_mount_policy(tmp_path, operation, expected):
    a=approval(tmp_path,operation)
    assert s.parse(s.canonical(a),b"runtime")==a
    p=s.paths(a)
    assert p["project_lock"]==Path(a["project"])/"state/box-control.lock"
    assert p["dns"]==Path(a["project"])/"state/mounts/persistent"/a["storage_id"]/"certificate-data/dns"
    key=s.digest(a["project"].encode())
    assert p["records"]==s.AUTH_ROOT/"records"/key
    assert p["receipts"]==s.AUTH_ROOT/"https-receipts"/key
    assert dict(s.writable_paths(a))=={k:p[k] for k in expected}
    for change in ({"operation":"shell"},{"project":"/usr/bin"},
                   {"storage_id":"../../etc"},{"uid":0},{"runtime_approval_sha256":"f"*64},
                   {"argv":[]},{"mounts":["/etc"]},
                   {"request_id":str(uuid.uuid4()) if operation=="receive" else None}):
        with pytest.raises(s.ScopeHold):
            s.parse(s.canonical(dict(a,**change)),b"runtime")
    with pytest.raises(s.ScopeHold):
        s.parse(s.canonical(a)+b"\n",b"runtime")


@pytest.fixture
def disposable(tmp_path, monkeypatch):
    monkeypatch.setattr(s,"AUTH_ROOT",tmp_path/"authority")
    monkeypatch.setattr(s,"RUNTIME",tmp_path/"runtime")
    a=approval(tmp_path,"receive")
    p=s.paths(a)
    for k in ("project","records","receipts","dns"):
        p[k].mkdir(parents=True,mode=0o700,exist_ok=True)
    for k in ("project_lock","provision_lock","receiver_lock"):
        p[k].touch(mode=0o600)
    (s.RUNTIME/"operations").mkdir(parents=True)
    (s.RUNTIME/"approval.json").write_bytes(b"runtime")
    a["identities"]={key:s.inode_identity(path.lstat()) for key,path in p.items()}
    # Ordinary source CI models the selected root/grant ownership, not file
    # identities, symlink handling, live name readback or lock replacement.
    monkeypatch.setattr(s,"verify_inode",lambda a,k,st:s.require(
        s.inode_identity(st)==a["identities"][k]))
    monkeypatch.setattr(s,"read_protected",lambda path:Path(path).read_bytes())
    selection=s.selection_path(p["project"])
    selection.write_bytes(s.canonical(a))
    return a,p,selection,SimpleNamespace(path=p["project"])


@pytest.mark.parametrize("change", ["selection","runtime","lock","dns","symlink"])
def test_running_scope_refuses_replacement_or_changed_inode(disposable,change):
    a,p,selection,project=disposable
    with s.selected(project,"receive"):
        s.check_live(project)
        if change=="selection":
            tmp=selection.with_suffix(".new")
            tmp.write_bytes(s.canonical(dict(a,operation_id=str(uuid.uuid4()))))
            os.replace(tmp,selection)
        elif change=="runtime":
            (s.RUNTIME/"approval.json").write_bytes(b"changed")
        elif change=="lock":
            old=p["provision_lock"].with_suffix(".retained")
            p["provision_lock"].rename(old)
            p["provision_lock"].touch(mode=0o600)
        elif change=="dns":
            p["dns"].rename(p["dns"].with_name("old-dns"))
            p["dns"].mkdir(mode=0o700)
        else:
            old=p["records"].with_name("retained")
            p["records"].rename(old)
            p["records"].symlink_to(old,target_is_directory=True)
        with pytest.raises((s.ScopeHold,OSError)):
            s.check_live(project)


def test_lock_inode_shared_with_existing_project_flock(disposable):
    from zog.box_control.locking import ProjectLock
    from zog.root_control import issuer_credentials as c
    a,p,selection,project=disposable
    with s.selected(project,"receive"):
        with ProjectLock(p["project_lock"]):
            with pytest.raises(c.IssuerCredentialError,match="busy"):
                with c._existing_lock(p["project_lock"],private=False,timeout=0):
                    pytest.fail("same lock inode not contended")
        with c._existing_lock(p["project_lock"],private=False,timeout=0):
            s.check_live(project)


@pytest.mark.skipif(os.environ.get("ZOG_TEST_RECEIVER_MOUNTS")!="1",
                    reason="separate disposable private-mount namespace step")
@pytest.mark.parametrize("operation", ["receive","cancel","recover"])
def test_kernel_writable_mounts_and_live_readonly_authority(tmp_path,monkeypatch,operation):
    # Run only inside a disposable, root private mount namespace.
    assert os.geteuid()==0
    monkeypatch.setattr(s,"AUTH_ROOT",tmp_path/"authority")
    a=approval(tmp_path,operation)
    p=s.paths(a)
    for key in ("project","records","receipts","dns"):
        p[key].mkdir(parents=True,mode=0o700,exist_ok=True)
    os.chown(p["dns"],a["uid"],a["gid"])
    for key in ("project_lock","provision_lock","receiver_lock"):
        p[key].touch(mode=0o600)
    a["identities"]={k:s.inode_identity(path.lstat()) for k,path in p.items()}
    source_authority=s.AUTH_ROOT/"authority.json"
    source_authority.write_bytes(b"old")
    capsule=tmp_path/"capsule"
    root=capsule/"rootfs"
    monkeypatch.setattr(launcher,"CAPSULE",capsule)
    root.mkdir(parents=True)
    for source in (p["project"],s.AUTH_ROOT):
        (root/source.relative_to("/")).mkdir(parents=True)
    def cmd(*args):
        subprocess.run(args,check=True,capture_output=True)
    def bind_ro(source,target):
        cmd("/usr/bin/mount","--bind",str(source),str(target))
        cmd("/usr/bin/mount","-o","remount,bind,ro,nosuid,nodev,noexec",str(target))
    # Root directory plus dedicated live data views, no real host state.
    bind_ro(root,root)
    bind_ro(s.AUTH_ROOT,root/s.AUTH_ROOT.relative_to("/"))
    bind_ro(p["project"],root/p["project"].relative_to("/"))
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try:
        targets=launcher._apply_writable_mounts(fd,a,s)
        assert set(targets)=={str(root/path.relative_to("/")) for _,path in s.writable_paths(a)}
        for k in ("records","receipts","dns"):
            target=root/p[k].relative_to("/")/"probe"
            if k=="receipts" or operation=="receive":
                target.write_bytes(b"probe")
                assert (p[k]/"probe").read_bytes()==b"probe"
            else:
                with pytest.raises(OSError) as exc:
                    target.write_bytes(b"probe")
                assert exc.value.errno==errno.EROFS
        for k in ("project_lock","provision_lock","receiver_lock"):
            target=root/p[k].relative_to("/")
            assert target.stat().st_ino==p[k].stat().st_ino
            with target.open("r+b") as stream:
                stream.write(b"lock")
            assert p[k].read_bytes()==b"lock"
        view=root/source_authority.relative_to("/")
        assert view.read_bytes()==b"old"
        original=view.stat().st_ino
        replacement=source_authority.with_suffix(".new")
        replacement.write_bytes(b"revoked")
        os.replace(replacement,source_authority)
        assert view.read_bytes()==b"revoked" and view.stat().st_ino!=original
        with pytest.raises(OSError) as exc:
            view.write_bytes(b"unauthorized")
        assert exc.value.errno==errno.EROFS
    finally:
        os.close(fd)
        cmd("/usr/bin/umount","-R",str(root))
