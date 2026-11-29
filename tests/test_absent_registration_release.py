"""Ordinary absent release/forget is not deletion authority."""
import os
from pathlib import Path

import pytest

from zog.root_control import build
from zog.root_control.build import BuildBackend
from zog.root_control.systemd import BusctlSystemdBackend, SystemdBackendError


@pytest.fixture
def absent(tmp_path):
    project = tmp_path / 'project'
    project.mkdir()
    backend = BuildBackend(BusctlSystemdBackend(), tmp_path / 'privileged')
    rid = 'a'*32
    peer = (os.geteuid(), os.getegid())
    return backend, project, rid, peer


@pytest.mark.parametrize('level', ['store-missing', 'area-missing', 'resource-missing'])
def test_release_and_forget_never_created(absent, monkeypatch, level):
    backend, project, rid, peer = absent
    path = backend.resource_path(project, rid)
    anchor = backend.directory.parent
    if level != 'store-missing':
        backend.directory.mkdir()
        anchor = backend.directory
    if level == 'resource-missing':
        path.parent.mkdir()
        anchor = path.parent
    synced = []
    real_sync = build.synchronize_directory
    def sync(directory):
        synced.append(directory)
        real_sync(directory)
    monkeypatch.setattr(build, 'synchronize_directory', sync)
    call = dict(project_root=project, build_root_id=rid, _peer=peer)
    assert backend.registration_status(project_root=project, resource_id=rid) == {
        'resource_id': rid, 'state': 'absent'}
    for _ in range(2):
        assert backend.release(**call) == {'state': 'released'}
        backend.forget(**call)
    assert synced == [anchor]*4
    assert not path.exists() and not backend._forget_path(path).exists()
    assert backend.directory.exists() == (level != 'store-missing')
    assert path.parent.exists() == (level == 'resource-missing')


@pytest.mark.parametrize('evidence', ['empty', 'job', 'root', 'device', 'unknown',
                                      'link', 'sidecar', 'manifest-link', 'area-link'])
def test_partial_footprint_is_not_absent(absent, evidence):
    backend, project, rid, peer = absent
    path = backend.resource_path(project, rid)
    path.parent.mkdir(parents=True)
    if evidence == 'area-link':
        path.parent.rmdir()
        path.parent.symlink_to(path.parent.with_name('missing'))
    elif evidence == 'sidecar':
        (path.parent / (rid + '.forget.json.x.pending')).write_text('{}')
    elif evidence == 'link':
        path.symlink_to(path.parent / 'missing')
    else:
        path.mkdir()
        if evidence == 'job':
            (path/'jobs').mkdir()
            (path/'jobs'/'job.json').write_text('{}')
        elif evidence == 'root':
            (path/'root').mkdir()
        elif evidence == 'device':
            os.mkfifo(path/'permission-test-null')
        elif evidence == 'unknown':
            (path/'unknown').write_text('retain')
        elif evidence == 'manifest-link':
            (path/'registration.json').symlink_to(path/'missing')
    call = dict(project_root=project, build_root_id=rid, _peer=peer)
    for action in (lambda: backend.registration_status(project_root=project, resource_id=rid),
                   lambda: backend.release(**call), lambda: backend.forget(**call)):
        with pytest.raises((SystemdBackendError, FileNotFoundError)):
            action()
    if evidence == 'sidecar':
        assert (path.parent / (rid + '.forget.json.x.pending')).is_file()
    elif evidence == 'area-link':
        assert path.parent.is_symlink()
    else:
        assert path.exists() or path.is_symlink()
    assert not backend._forget_path(path).exists()


def test_inaccessible_and_sync_failure_hold(absent, monkeypatch):
    backend, project, rid, peer = absent
    path = backend.resource_path(project, rid)
    call = dict(project_root=project, build_root_id=rid, _peer=peer)
    backend.directory.mkdir()
    path.parent.mkdir()
    original = Path.lstat
    def denied(self):
        if self == path.parent:
            raise PermissionError('injected inspection denial')
        return original(self)
    with monkeypatch.context() as m:
        m.setattr(Path, 'lstat', denied)
        for action in (lambda: backend.registration_status(project_root=project, resource_id=rid),
                       lambda: backend.release(**call), lambda: backend.forget(**call)):
            with pytest.raises(PermissionError):
                action()
    with monkeypatch.context() as m:
        def fail(_):
            raise OSError('injected directory barrier failure')
        m.setattr(build, 'synchronize_directory', fail)
        for action in (backend.release, backend.forget):
            with pytest.raises(OSError, match='barrier failure'):
                action(**call)
    assert backend.release(**call) == {'state': 'released'}
    backend.forget(**call)
