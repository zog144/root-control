"""Actual Linux kernel checks for the restricted supervisor; no real keys."""
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import uuid

import pytest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("supervisor",ROOT/"tools/archive_recovery_supervisor.py")
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
pytestmark=pytest.mark.skipif(os.geteuid()!=0 or os.getegid()!=0,reason="actual root disposable lane")


@pytest.fixture
def private():
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="zog-supervisor-") as p:
        yield Path(p)


def selected_backing(path):
    # Fixture measures the independently chosen original backing before fault.
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        mid=s.mount_id(fd)
        row=next(line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()
                 if line.split()[0]==str(mid))
        n=row.index("-")
        return dict(identity=s.identity(fd),mount_id=mid,mount_root=row[3],
                    source=row[n+2],fstype=row[n+1],major_minor=row[2],
                    boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    finally:os.close(fd)


def test_actual_state_identity_and_substitution(private):
    path=private/"state";path.mkdir()
    expected=selected_backing(path)
    fd=s.open_path(path,directory=True)
    try:
        assert s.backing(path,expected,held=fd)==expected["mount_id"]
        path.rename(private/"retained");path.mkdir()
        with pytest.raises(s.Hold):s.backing(path,expected,held=fd)
    finally:os.close(fd)


def test_actual_peer_and_socket_substitution(private):
    server=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    address=str(private/"original.sock")
    server.bind(address);server.listen(1);server.settimeout(5)
    env=dict(os.environ,INVOCATION_ID=uuid.uuid4().hex)
    # Runner toolcache is runner-owned; the source check correctly refuses it.
    executable=str(Path("/usr/bin/python3").resolve())
    child=subprocess.Popen([executable,"-I","-B","-c",
        "import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);"
        "s.connect(sys.argv[1]); s.recv(1)",address],env=env)
    try:
        conn,_=server.accept()
        with conn:
            expected=dict(process=s.proc_identity(child.pid),socket_identity=s.identity(conn.fileno()),
                          app_source_sha256="sha256:"+"a"*64)
            peer=s.Peer(conn,expected,approved_sha256=s.digest(expected))
            try:
                assert peer.check()
                for change in ({"starttime":"0"},{"pid":os.getpid()},
                               {"invocation_id":"0"*32},{"executable_sha256":"0"*64}):
                    bad=dict(expected,process=dict(expected["process"],**change))
                    with pytest.raises((s.Hold,OSError)):s.Peer(conn,bad,approved_sha256=s.digest(bad))
                with pytest.raises(s.Hold):s.Peer(conn,expected,approved_sha256="0"*64)
                other,remote=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                try:
                    peer.sock=other
                    with pytest.raises(s.Hold):peer.check()
                finally:
                    other.close();remote.close();peer.sock=conn
                conn.send(b"x")
                assert child.wait(timeout=5)==0
                with pytest.raises(s.Hold):peer.check()
            finally:peer.close()
    finally:
        server.close()
        if child.poll() is None:child.kill();child.wait()


def test_actual_process_hardening():
    pid=os.fork()
    if pid==0:
        try:
            s.harden()
            for action in (os.fork,lambda:os.execve("/bin/true",["true"],{}),
                           lambda:socket.socket(socket.AF_INET,socket.SOCK_STREAM)):
                try:
                    result=action()
                except PermissionError:continue
                if isinstance(result,int) and result>0:os.waitpid(result,0)
                os._exit(21)
            libc=ctypes.CDLL(None,use_errno=True)
            assert libc.prctl(3,0,0,0,0)==0
            assert libc.prctl(39,0,0,0,0)==1
            os._exit(0)
        except BaseException:os._exit(22)
    assert os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])==0


def test_protected_selection_and_hash(private):
    p=private/"selection.json";p.write_bytes(b'{"schema":"fixture"}');p.chmod(0o600)
    assert s.read_file(p,private=True)==p.read_bytes()
    p.chmod(0o644)
    with pytest.raises(s.Hold):s.read_file(p,private=True)
    link=private/"link";link.symlink_to(p)
    with pytest.raises(OSError):s.read_file(link)
    assert s.file_hash(p)==hashlib.sha256(p.read_bytes()).hexdigest()
    with pytest.raises(s.Hold):json.loads('{"a":1,"a":2}',object_pairs_hook=s.unique)


mounts=pytest.mark.skipif(os.environ.get("ZOG_ARCHIVE_SUPERVISOR_MOUNTS")!="1",
                          reason="private mount namespace lane")


@mounts
def test_actual_same_device_state_bind_refused(private):
    path=private/"state";path.mkdir()
    expected=selected_backing(path)
    subprocess.run(["mount","--bind",str(path),str(path)],check=True)
    try:
        assert selected_backing(path)["identity"]==expected["identity"]
        with pytest.raises(s.Hold):s.backing(path,expected)
    finally:subprocess.run(["umount",str(path)],check=True)


@mounts
def test_actual_readonly_runtime_and_writable_backing_refusal(private):
    path=private/"runtime";path.mkdir()
    other=private/"alias";other.mkdir()
    subprocess.run(["mount","-t","tmpfs","-o","mode=0755","tmpfs",str(path)],check=True)
    try:
        a=path/"one.py";a.write_bytes(b"")
        b=path/"two.py";b.write_bytes(b"VALUE=1\n")
        expected={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (a,b)}
        subprocess.run(["mount","--bind",str(path),str(other)],check=True)
        try:
            subprocess.run(["mount","-o","remount,bind,ro",str(other)],check=True)
            with pytest.raises(s.Hold):s.verify_runtime(
                {str(other/Path(p).name):v for p,v in expected.items()},[str(other)])
        finally:subprocess.run(["umount",str(other)],check=True)
        subprocess.run(["mount","-o","remount,ro",str(path)],check=True)
        s.verify_runtime(expected,[str(path)])
        with pytest.raises(s.Hold):s.verify_runtime(dict(expected,**{str(a):"0"*64}),[str(path)])
        with pytest.raises((s.Hold,OSError)):s.verify_runtime({str(b):expected[str(b)],str(private/"absent"):"0"*64},[str(path)])
        with pytest.raises(s.Hold):s.verify_runtime({str(a):expected[str(a)]},[str(path)])
    finally:subprocess.run(["umount",str(path)],check=True)


class Header(ctypes.Structure):
    _fields_=[("version",ctypes.c_uint32),("pid",ctypes.c_int)]
class Cap(ctypes.Structure):
    _fields_=[("effective",ctypes.c_uint32),("permitted",ctypes.c_uint32),("inheritable",ctypes.c_uint32)]
class IOVec(ctypes.Structure):
    _fields_=[("base",ctypes.c_void_p),("length",ctypes.c_size_t)]


def drop_role_caps(libc):
    # Ordinary root role, not the trusted host administrator.
    last=int(Path("/proc/sys/kernel/cap_last_cap").read_text())
    for cap in range(last+1):
        assert libc.prctl(24,cap,0,0,0)==0
    assert libc.capset(ctypes.byref(Header(0x20080522,0)),(Cap*2)())==0
    assert libc.prctl(38,1,0,0,0)==0
    status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines()
                if ":" in line)
    assert all(int(status[k].strip(),16)==0 for k in
               ("CapEff","CapPrm","CapInh","CapBnd","CapAmb"))


@mounts
def test_other_root_service_role_cannot_read_key_or_recovery_memory(private):
    # Ephemeral dummy file and synthetic memory only. The recovery process
    # is nondumpable and the OTHER role gets a private masked mount + no caps.
    keydir=private/"signer";keydir.mkdir(mode=0o700)
    key=keydir/"signer-key.raw";key.write_bytes(b"x"*32);key.chmod(0o600)
    empty=private/"masked";empty.mkdir(mode=0o700)
    ready_r,ready_w=os.pipe();stop_r,stop_w=os.pipe()
    target=os.fork()
    if target==0:
        os.close(ready_r);os.close(stop_w)
        try:
            s.harden()
            fd=os.open(key,os.O_RDONLY|os.O_CLOEXEC)
            marker=ctypes.create_string_buffer(b"synthetic")
            os.write(ready_w,f"{fd} {ctypes.addressof(marker)}".encode())
            os.close(ready_w)
            os.read(stop_r,1)
            os.close(fd)
            os._exit(0)
        except BaseException:os._exit(31)
    os.close(ready_w);os.close(stop_r)
    try:
        data=os.read(ready_r,128)
        assert data
        fd,address=map(int,data.split())
        # Verify the target actually holds the selected dummy key; root
        # administrator can access the original path, unlike the test role.
        assert key.stat().st_size==32
        attacker=os.fork()
        if attacker==0:
            try:
                libc=ctypes.CDLL(None,use_errno=True)
                assert libc.unshare(0x00020000)==0
                subprocess.run(["mount","--make-rprivate","/"],check=True)
                subprocess.run(["mount","--bind",str(empty),str(keydir)],check=True)
                drop_role_caps(libc)
                for path in (key,Path(f"/proc/{target}/mem"),
                             Path(f"/proc/{target}/fd/{fd}"),
                             Path(f"/proc/{target}/root")/str(key).lstrip("/")):
                    try:opened=os.open(path,os.O_RDONLY)
                    except OSError as e:
                        assert e.errno in (errno.EACCES,errno.EPERM,errno.ENOENT)
                    else:os.close(opened);os._exit(32)
                local=ctypes.create_string_buffer(1)
                a=IOVec(ctypes.addressof(local),1);b=IOVec(address,1)
                libc.process_vm_readv.restype=ctypes.c_ssize_t
                assert libc.process_vm_readv(target,ctypes.byref(a),1,ctypes.byref(b),1,0)==-1
                assert ctypes.get_errno() in (errno.EACCES,errno.EPERM)
                os._exit(0)
            except BaseException:os._exit(33)
        assert os.waitstatus_to_exitcode(os.waitpid(attacker,0)[1])==0
    finally:
        os.close(ready_r);os.close(stop_w)
        assert os.waitstatus_to_exitcode(os.waitpid(target,0)[1])==0


def test_production_dispatch_disabled():
    assert s.LIVE_ACTIVATION is False
    with pytest.raises(SystemExit,match="activation HOLD"):s.main()


def test_effective_manager_selection_refuses_foreign_process_or_writes(monkeypatch):
    from types import SimpleNamespace
    unit="/etc/systemd/system/"+s.SERVICE
    process=dict(pid=123,invocation_id="a"*32,cgroup="0::/system.slice/"+s.SERVICE+"\n")
    state="/state/archive"
    values=dict(Id=s.SERVICE,MainPID="123",InvocationID=process["invocation_id"],
        ControlGroup="/system.slice/"+s.SERVICE,FragmentPath=unit,DropInPaths="",
        ExecStart="approved fixture command",User="root",Group="root",PrivateMounts="yes",
        PrivateNetwork="yes",NoNewPrivileges="yes",CapabilityBoundingSet="cap_dac_override",
        ProtectSystem="strict",ReadWritePaths=state,LoadState="loaded")
    monkeypatch.setattr(s,"file_hash",lambda _: "a"*64)
    current=dict(values)
    def manager(args,**kwargs):
        assert args[-1]==s.SERVICE
        return SimpleNamespace(stdout="\n".join(k+"="+v for k,v in current.items()))
    monkeypatch.setattr(s.subprocess,"run",manager)
    assert s.verify_manager(unit,process,values,"a"*64,state)
    for change in (dict(MainPID="124"),dict(InvocationID="b"*32),
                   dict(DropInPaths="/foreign.conf"),dict(PrivateNetwork="no"),
                   dict(ReadWritePaths=state+" /etc"),dict(CapabilityBoundingSet="cap_sys_ptrace")):
        current.clear();current.update(values,**change)
        with pytest.raises(s.Hold):s.verify_manager(unit,process,current,"a"*64,state)


def test_no_unknown_companion_source():
    with pytest.raises(s.Hold):s.verify_companions({})


def test_original_packet_sender_not_just_connecting_peer(private):
    server=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    address=str(private/"packet.sock");server.bind(address);server.listen(1);server.settimeout(5)
    env=dict(os.environ,INVOCATION_ID=uuid.uuid4().hex)
    executable=str(Path("/usr/bin/python3").resolve())
    code="""import os,socket,sys,array
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
s.connect(sys.argv[1])
s.recv(1)
s.send(b'original')
p=os.fork()
if p==0:
    s.send(b'substituted')
    os._exit(0)
os.waitpid(p,0)
fd=os.open('/dev/null',os.O_RDONLY)
s.sendmsg([b'foreign-right'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))])
os.close(fd)
s.recv(1)
"""
    child=subprocess.Popen([executable,"-I","-B","-c",code,address],env=env)
    try:
        conn,_=server.accept()
        with conn:
            conn.settimeout(5)
            expected=dict(process=s.proc_identity(child.pid),socket_identity=s.identity(conn.fileno()),
                          app_source_sha256="sha256:"+"a"*64)
            peer=s.Peer(conn,expected,approved_sha256=s.digest(expected))
            try:
                guarded=s.CredentialSocket(conn,expected["process"]);peer.sock=guarded
                conn.send(b"x")
                assert guarded.recvmsg(32,80)[0]==b"original"
                # A forked sender inherits the same socket. SO_PEERCRED and
                # the pidfd still identify the original connector.
                assert peer.check()
                with pytest.raises(s.Hold,match="packet sender"):
                    guarded.recvmsg(32,80)
                count=len(os.listdir("/proc/self/fd"))
                with pytest.raises(s.Hold,match="packet sender"):
                    guarded.recvmsg(32,80)
                assert len(os.listdir("/proc/self/fd"))==count
                assert peer.check()
                conn.send(b"x")
                assert child.wait(timeout=5)==0
            finally:peer.close()
    finally:
        server.close()
        if child.poll() is None:child.kill();child.wait()


@mounts
def test_other_role_private_pid_view_excludes_host_root_aliases(private):
    keydir=private/"signer";keydir.mkdir(mode=0o700)
    key=keydir/"signer-key.raw";key.write_bytes(b"x"*32);key.chmod(0o600)
    masked=private/"masked";masked.mkdir(mode=0o700)
    host_pid=os.getpid()
    outer=os.fork()
    if outer==0:
        try:
            libc=ctypes.CDLL(None,use_errno=True)
            assert libc.unshare(0x00020000|0x20000000)==0
            # The first child MUST remain PID 1 for the lifetime of this
            # namespace; running mount as the first child would destroy it.
            inner=os.fork()
            if inner==0:
                try:
                    subprocess.run(["mount","--make-rprivate","/"],check=True)
                    subprocess.run(["mount","-t","proc","proc","/proc"],check=True)
                    subprocess.run(["mount","--bind",str(masked),str(keydir)],check=True)
                    drop_role_caps(libc)
                    assert os.getpid()==1
                    assert not Path(f"/proc/{host_pid}").exists()
                    for path in (key,Path("/proc/1/root")/str(key).lstrip("/"),
                                 Path(f"/proc/{host_pid}/root")/str(key).lstrip("/")):
                        try:fd=os.open(path,os.O_RDONLY)
                        except OSError as e:
                            assert e.errno in (errno.ENOENT,errno.EACCES,errno.EPERM)
                        else:os.close(fd);os._exit(41)
                    os._exit(0)
                except BaseException:os._exit(42)
            os._exit(os.waitstatus_to_exitcode(os.waitpid(inner,0)[1]))
        except BaseException:os._exit(43)
    assert os.waitstatus_to_exitcode(os.waitpid(outer,0)[1])==0


@mounts
def test_exact_real_publisher_companions_and_substitution(private):
    """Actual readonly backing, exact successor plus independently rehashed negatives."""
    import shutil
    runtime=private/"runtime";runtime.mkdir()
    subprocess.run(["mount","-t","tmpfs","-o","mode=0755","tmpfs",str(runtime)],check=True)
    try:
        for suffix in s.CRITICAL:
            if suffix.startswith("zog/host_install/"):
                source=ROOT/"companions/host-install-supervisor/src"/suffix
            elif suffix.startswith("zog/archive_mirror/"):
                source=ROOT/"companions/archive-mirror-supervisor/src"/suffix
            else:
                source=ROOT/"tools"/suffix
            target=runtime/suffix
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(source,target)
        publisher=runtime/"zog/archive_mirror/provider_credentials.py"
        adapter=runtime/"zog/archive_mirror/provider_fd_adapter.py"
        role=runtime/"zog/host_install/archive_ack_recovery_role.py"
        prior=ROOT/"companions/archive-mirror-prior-publisher/src/zog/archive_mirror/provider_credentials.py"
        assert s.CRITICAL["zog/archive_mirror/provider_credentials.py"]=="3b8bedf844288ed6eca006b52b3f6ea3e14cc7b8"
        assert s.CRITICAL["zog/archive_mirror/provider_fd_adapter.py"]=="74c67cdd8059d1f4d7d13319585596fe626bcddf"
        def inventory():
            return {str(p):hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in runtime.rglob("*") if p.is_file()}
        def remount(mode):
            subprocess.run(["mount","-o","remount,"+mode,str(runtime)],check=True)
        approved=inventory()
        remount("ro")
        s.verify_runtime(approved,[str(runtime)])
        selected=s.verify_companions(approved)
        assert selected["zog.archive_mirror.provider_credentials"]==str(publisher)
        assert selected["zog.archive_mirror.provider_fd_adapter"]==str(adapter)
        assert selected["zog.host_install.archive_ack_recovery_role"]==str(role)
        for target,foreign in ((publisher,prior.read_bytes()),
                               (adapter,adapter.read_bytes()+b"\n# foreign adapter\n"),
                               (role,role.read_bytes()+b"\n# foreign recovery role\n")):
            original=target.read_bytes()
            remount("rw");target.write_bytes(foreign);remount("ro")
            rehashed=inventory()
            assert rehashed[str(target)]!=approved[str(target)]
            s.verify_runtime(rehashed,[str(runtime)])
            with pytest.raises(s.Hold,match="reviewed companion bytes differ"):
                s.verify_companions(rehashed)
            with pytest.raises(s.Hold,match="runtime bytes differ"):
                s.verify_runtime(approved,[str(runtime)])
            remount("rw");target.write_bytes(original);remount("ro")
            assert s.verify_companions(approved)==selected
        wrong=dict(approved);wrong[str(publisher)]="0"*64
        with pytest.raises(s.Hold,match="reviewed companion bytes differ"):
            s.verify_companions(wrong)
        duplicate=dict(approved);duplicate[str(private/"duplicate"/"zog/archive_mirror/provider_credentials.py")]=approved[str(publisher)]
        with pytest.raises(s.Hold,match="missing or ambiguous reviewed companion"):
            s.verify_companions(duplicate)
    finally:subprocess.run(["umount",str(runtime)],check=True)
