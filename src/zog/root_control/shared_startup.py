"""Owner-controlled production startup for the optional shared controller.

Fixed production paths, no request-selected configuration or automatic
activation. The absence of configuration is isolated-only on hosts that
have never allocated the protected shared state.
"""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat

from .build import BuildBackend
from .shared_compilation import directory, fields, inode, mount_id, need, read_json, SharedStore
from .shared_execution import SharedExecution
from .systemd import BusctlSystemdBackend

CONFIG=Path("/etc/zog/shared-execution.json")
STORE=Path("/var/lib/zog/shared-build-resources")
APPROVALS=Path("/var/lib/zog/shared-build-approvals")


def read_config(path):
    for p in (path,*path.parents):
        st=p.lstat()
        need(st.st_uid==st.st_gid==0 and not st.st_mode&0o022 and
             (stat.S_ISREG(st.st_mode) if p==path else stat.S_ISDIR(st.st_mode)),
             "unprotected shared startup configuration")
    st=path.lstat()
    need(st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,
         "shared startup configuration must be root:root 0600")
    with directory(path.parent,(0,0)) as fd:mid=mount_id(fd)
    cfg=read_json(path,(0,0),mid)
    fields(cfg,"schema mode")
    need(cfg["schema"]=="zog-shared-startup-v1" and cfg["mode"] in ("recovery","enabled"),
         "unsupported shared startup configuration")
    return cfg


@contextmanager
def configured_daemon(socket_path,*,journal_barrier=None,socket_group_gid=None,
                      config=CONFIG,store=STORE,approvals=APPROVALS,
                      systemd_backend=None,ordinary_directory=None):
    """Internal path overrides exist for disposable tests only; main uses fixed paths."""
    from .daemon import RootControlDaemon
    config,store,approvals=map(Path,(config,store,approvals))
    if not config.exists() and not config.is_symlink():
        # Refuse unsafe downgrade even if only retained history remains.
        # Keep the configured recovery mode for isolated use on such hosts.
        need(not any(p.exists() or p.is_symlink() for p in (store,approvals)),
             "shared state installed but startup configuration absent")
        kwargs=dict(journal_barrier=journal_barrier,socket_group_gid=socket_group_gid)
        if systemd_backend is not None:kwargs['systemd_backend']=systemd_backend
        yield RootControlDaemon(socket_path,**kwargs)
        return
    need(os.geteuid()==os.getegid()==0,"privileged shared daemon required")
    cfg=read_config(config)
    # Installer creates these directories; startup never silently creates,
    # repairs, adopts or changes owner/mode of protected state.
    private=SharedStore(store,authorize=lambda *_:False,workspace_admit=lambda *_:False,
                        quiet=lambda *_:False)
    for p in (store,approvals):
        private._private(p)
        need(p.stat().st_gid==0,"shared startup directory group differs")
    need(not store.is_relative_to(approvals) and not approvals.is_relative_to(store),
         "overlapping shared startup directories")
    SharedExecution._mount_namespace()
    manager=systemd_backend or BusctlSystemdBackend()
    need(manager.version()>=250,"systemd 250 or later required")
    if cfg["mode"]=="enabled":
        need(journal_barrier is not None and journal_barrier.server is not None,
             "shared enabled startup requires the selected running journal broker")
        need(Path("/sys/fs/cgroup/cgroup.controllers").is_file(),
             "shared enabled startup requires cgroup v2")
    # Long-lived exclusive lease, separate from the per-request admission
    # lock. Prevent another configured daemon from unlinking its socket.
    # A legacy daemon/direct privileged actor must be excluded externally.
    lease=approvals/"daemon.lock"
    fd=os.open(lease,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and
             st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and
             inode(st)==inode(lease.lstat()),"foreign shared daemon lease")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        ordinary=BuildBackend(manager,journal_barrier=journal_barrier,**(
            {} if ordinary_directory is None else {"directory":ordinary_directory}))
        shared=SharedExecution(manager,store,approvals,ordinary,
                               journal_barrier=journal_barrier,mode=cfg["mode"])
        yield RootControlDaemon(socket_path,systemd_backend=manager,
                               journal_barrier=journal_barrier,
                               socket_group_gid=socket_group_gid,shared_execution=shared)
    finally:os.close(fd)
