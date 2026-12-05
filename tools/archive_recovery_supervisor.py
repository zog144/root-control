"""Restricted archive recovery supervisor candidate. No native activation.

Trusted OS bootstrap (Python -I -S -B) and independently approved manager
selection are the TCB. No user-facing RPC, path selection, plugin or signer
service. The same process invokes the installer role. This is not a proof
of isolation from unrestricted host root.
"""
import array
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import select
import socket
import stat
import struct
import subprocess
import sys
import time
from contextlib import contextmanager

LIVE_ACTIVATION = False
APPROVAL = Path("/etc/zog/archive-recovery/selection.json")
APPROVAL_DIGEST = Path("/etc/zog/archive-recovery/selection.sha256")
SERVICE = "zog-archive-ack-recovery.service"
SYSTEMCTL = "/usr/bin/systemctl"
SCHEMA = "zog-archive-recovery-supervisor-v1"


class Hold(ValueError):
    pass


def need(condition, reason="restricted archive recovery refused"):
    if not condition:
        raise Hold(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def exact(value, fields):
    need(type(value) is dict and set(value) == set(fields.split()), "foreign selection fields")


def sha(value):
    need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "invalid digest")


def unique(items):
    out = {}
    for k, v in items:
        need(k not in out, "duplicate selection field")
        out[k] = v
    return out


def open_path(path, *, directory=False):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "noncanonical path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for i, part in enumerate(path.parts[1:]):
            final = i == len(path.parts)-2
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            if not final or directory:
                flags |= os.O_DIRECTORY
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            need(st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022,
                 "unprotected selection path")
            need(stat.S_ISDIR(st.st_mode) if not final or directory else
                 stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "foreign selection object")
        return fd
    except BaseException:
        os.close(fd)
        raise


def identity(fd):
    s = os.fstat(fd)
    return [s.st_dev, s.st_ino]


def mount_id(fd):
    rows = [s.split()[1] for s in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
            if s.startswith("mnt_id:")]
    need(len(rows) == 1, "missing actual mount identity")
    return int(rows[0])


def fingerprint(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_file(path, *, limit=16*1024*1024, private=False, readonly=False, expected_mount=None):
    fd = open_path(path)
    try:
        before = os.fstat(fd)
        need(0 <= before.st_size <= limit, "selected file size differs")
        if private:
            need(stat.S_IMODE(before.st_mode) == 0o600, "selection not private")
        if readonly:
            _immutable_mount(fd)
        if expected_mount is not None:
            need(mount_id(fd)==expected_mount,"selected file backing differs")
        raw = os.pread(fd, before.st_size+1, 0)
        named = open_path(path)
        try:
            need(len(raw) == before.st_size and
                 fingerprint(before) == fingerprint(os.fstat(fd)) == fingerprint(os.fstat(named))
                 and mount_id(fd) == mount_id(named), "selected file replaced")
        finally:
            os.close(named)
        return raw
    finally:
        os.close(fd)


def file_hash(path, *, readonly=False):
    return hashlib.sha256(read_file(path, limit=256*1024*1024, readonly=readonly)).hexdigest()


def proc_identity(pid):
    need(type(pid) is int and pid > 0, "invalid process")
    base = Path("/proc") / str(pid)
    def start():
        return (base/"stat").read_text().rsplit(")", 1)[1].split()[19]
    first = start()
    status = dict(line.split(":",1) for line in (base/"status").read_text().splitlines() if ":" in line)
    exe = os.readlink(base/"exe")
    fd = os.open(base/"exe", os.O_RDONLY | os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        with os.fdopen(os.dup(fd),"rb") as stream:
            exe_sha = hashlib.file_digest(stream,"sha256").hexdigest()
        named = open_path(exe)
        try:
            need(fingerprint(before)==fingerprint(os.fstat(fd))==fingerprint(os.fstat(named)),
                 "process executable replaced")
        finally:
            os.close(named)
    finally:
        os.close(fd)
    inv=[v.split(b"=",1)[1].decode("ascii") for v in (base/"environ").read_bytes().split(b"\0")
         if v.startswith(b"INVOCATION_ID=")]
    need(len(inv)==1 and re.fullmatch("[0-9a-f]{32}",inv[0]), "missing manager invocation identity")
    result = dict(pid=pid, starttime=first, invocation_id=inv[0], executable=exe, executable_sha256=exe_sha,
                  uid=[int(x) for x in status["Uid"].split()],
                  gid=[int(x) for x in status["Gid"].split()],
                  cgroup=(base/"cgroup").read_text(),
                  cmdline_sha256=hashlib.sha256((base/"cmdline").read_bytes()).hexdigest(),
                  boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    need(start()==first, "process identity changed")
    return result


class Peer:
    """Pin the existing connected socket, not a reconnect or claimed PID.

    SO_PEERCRED identifies the connecting process. The original trusted
    owner must also exclude socket transfer/other peer writers for its life.
    """
    def __init__(self, sock, expected, *, approved_sha256):
        exact(expected,"process socket_identity app_source_sha256")
        need(digest(expected)==approved_sha256, "unapproved original peer")
        self.sock=sock
        self.expected=json.loads(canonical(expected))
        self.owner=os.getpid()
        self.pidfd=os.pidfd_open(expected["process"]["pid"])
        try:
            self.check()
        except BaseException:
            os.close(self.pidfd)
            raise

    def check(self):
        need(os.getpid()==self.owner and self.sock.family==socket.AF_UNIX
             and self.sock.type & 15 == socket.SOCK_SEQPACKET, "foreign socket")
        need(identity(self.sock.fileno())==self.expected["socket_identity"], "socket substituted")
        self.sock.getpeername()
        p=self.expected["process"]
        creds=struct.unpack("3i",self.sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        need(creds==(p["pid"],p["uid"][1],p["gid"][1]), "kernel peer differs")
        poll=select.poll()
        poll.register(self.pidfd,select.POLLIN)
        need(not poll.poll(0), "original peer exited")
        need(proc_identity(p["pid"])==p, "original peer process differs")
        need(not poll.poll(0), "original peer exited")
        return True

    def close(self):
        os.close(self.pidfd)


class CredentialSocket:
    """Retain the exact socket; authenticate each original receipt packet.

    The installer deliberately accepts no ancillary payload. Strip only the
    one verified kernel SCM_CREDENTIALS record; reject and close all rights.
    No new transport, forwarding, or reconstructed socket.
    """
    def __init__(self,sock,process):
        self._socket=sock
        self._creds=(process["pid"],process["uid"][1],process["gid"][1])
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)

    def __getattr__(self,name):
        return getattr(self._socket,name)

    def recvmsg(self,size,ancillary,flags=0):
        need(self._socket.getsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED)==1,
             "original packet credentials disabled")
        data,anc,msgflags,address=self._socket.recvmsg(size,
            ancillary+socket.CMSG_SPACE(struct.calcsize("3i")),
            flags|socket.MSG_CMSG_CLOEXEC)
        credentials=[]
        rights=[]
        unexpected=False
        try:
            for level,kind,body in anc:
                if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS:
                    ints=array.array("i")
                    ints.frombytes(body[:len(body)//ints.itemsize*ints.itemsize])
                    rights.extend(ints)
                    unexpected=True
                elif level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS and len(body)==12:
                    credentials.append(struct.unpack("3i",body))
                else:
                    unexpected=True
            need(not unexpected and not msgflags&(socket.MSG_TRUNC|socket.MSG_CTRUNC)
                 and credentials==[self._creds],"original packet sender differs")
            return data,[],msgflags,address
        finally:
            for fd in rights:os.close(fd)


class OriginalChannel:
    """Wrap original-time channel only, never create one from recovery."""
    def __init__(self, channel, peer):
        need(channel.sock is peer.sock, "original channel socket differs")
        self.channel,self.peer=channel,peer
        peer.check()
        p=peer.expected["process"]
        need(channel.peer==dict(pid=p["pid"],uid=p["uid"][1],gid=p["gid"][1])
             and channel.policy["boot_id"]==p["boot_id"]
             and channel.policy["invocation_id"].replace("-","")==p["invocation_id"]
             and channel.policy["app_source_sha256"]==peer.expected["app_source_sha256"],
             "channel peer differs")
    def dispatch_once(self,fd):
        self.peer.check()
        result=self.channel.dispatch_once(fd)
        self.peer.check()
        return result
    def retain(self,*,now):
        self.peer.check()
        result=self.channel.retain(now=now)
        self.peer.check()
        return result
    def close(self):
        self.peer.close()


def original_channel(owner, sock, *, peer_selection, peer_sha256,
                     policy, transfer, request, signed_delivery):
    """Construct only at original delivery, under trusted owner selection.

    The exact installer original-time adapter performs one dispatch fence
    and original receipt pin. Override its socket guard at every internal
    boundary, not just a final post-publication assertion.
    """
    from zog.host_install.archive_original_receipt_pin import OriginalPublicationChannel
    # Authenticate the independently selected connecting peer before
    # enabling per-packet credentials on that same socket.
    peer=Peer(sock,peer_selection,approved_sha256=peer_sha256)
    try:
        guarded=CredentialSocket(sock,peer.expected["process"])
        peer.sock=guarded
        peer.check()
        class BoundChannel(OriginalPublicationChannel):
            def _verify_socket(self):
                peer.check()
                super()._verify_socket()
                peer.check()
        channel=BoundChannel(owner,guarded,policy=policy,transfer=transfer,
                              request=request,signed_delivery=signed_delivery)
        return OriginalChannel(channel,peer)
    except BaseException:
        peer.close()
        raise


def backing(path, expected, *, held=None):
    """Compare actual selected mount source/root/fs and same named inode.

    This is local backing evidence, not independent cloud-volume identity
    or anti-rollback proof. The owner must approve it for this boot.
    """
    exact(expected,"identity mount_id mount_root source fstype major_minor boot_id")
    fd=open_path(path,directory=True)
    try:
        mid=mount_id(fd)
        matches=[line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()
                 if line.split()[0]==str(mid)]
        need(len(matches)==1,"selected backing missing")
        row=matches[0]; sep=row.index("-")
        actual=dict(identity=identity(fd),mount_id=mid,mount_root=row[3],source=row[sep+2],
                    fstype=row[sep+1],major_minor=row[2],
                    boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
        need(actual==expected,"STATE backing differs")
        if held is not None:
            need(identity(held)==identity(fd) and mount_id(held)==mid,"held STATE substituted")
        return mid
    finally:
        os.close(fd)


def _immutable_mount(fd):
    mid=mount_id(fd)
    matches=[line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()
             if line.split()[0]==str(mid)]
    need(len(matches)==1,"runtime mount missing")
    row=matches[0]; sep=row.index("-")
    # A read-only bind of a writable backing is not an immutable runtime.
    need("ro" in row[5].split(",") and "ro" in row[sep+3].split(",")
         and os.fstatvfs(fd).f_flag & os.ST_RDONLY,"runtime backing is writable")


def verify_runtime(runtime, roots):
    """Verify complete approved regular-file trees before selected imports.

    Symlinked, writable or nested-mount source views are not accepted.
    Trusted OS interpreter/stdlib and loader are a separate bootstrap TCB;
    their exact mapped files must be in the independently approved inventory.
    """
    need(type(runtime) is dict and 1<len(runtime)<=8192 and type(roots) is list and roots
         and len(set(roots))==len(roots) and all(Path(r).is_absolute() and r!="/" and str(Path(r))==r for r in roots),
         "missing runtime inventory")
    for path, expected in runtime.items():
        sha(expected)
        need(file_hash(path,readonly=True)==expected,"runtime bytes differ")
    observed=set()
    for root in roots:
        fd=open_path(root,directory=True)
        try:
            mid=mount_id(fd)
            _immutable_mount(fd)
            def fail(error):raise error
            for base,dirs,files in os.walk(root,followlinks=False,onerror=fail):
                for name in dirs+files:
                    path=str(Path(base)/name)
                    child=open_path(path,directory=name in dirs)
                    try:
                        need(mount_id(child)==mid,"nested runtime mount")
                    finally:
                        os.close(child)
                    if name in files:
                        need(name not in ("sitecustomize.py","usercustomize.py") and not name.endswith((".pth",".pyc",".pyo")),
                             "unapproved import startup/cache file")
                        observed.add(path)
        finally:
            os.close(fd)
    selected={p for p in runtime if any(Path(p).is_relative_to(r) for r in roots)}
    need(observed==selected,"runtime inventory not closed")


# Exact reviewed first-party bytes, in addition to independently approved
# SHA256 inventory. A change to these companions requires separate review.
CRITICAL = {
    "zog/host_install/archive_ack_recovery_role.py":"e98e7c3e61590b2b2e0023e219e2b9a0f6641908",
    "zog/host_install/archive_ack_recovery.py":"e96f9040690bfb30b1b2f6a813ffee4ec989807f",
    "zog/host_install/archive_terminal_recovery.py":"29740e050e7d5f042841a03f6296e78733d9ebee",
    "zog/host_install/archive_state_lock_custody.py":"d92614861178d3d2ea0c2e19ce321e6b0c286af6",
    "zog/host_install/archive_provider_receiver.py":"926581a17690820e71245fff6a653f60a90dea7f",
    "zog/host_install/archive_provider_protected_ipc.py":"bea7a473a37d7ada67914e715c00ae3a2225446b",
    "zog/host_install/archive_original_receipt_pin.py":"c131cc5b771c4adb7b79468facebf66c89af8d07",
    "zog/archive_mirror/application_publication_recovery.py":"05b4cf28d6f32a6b14d9d063b9461bfa62a2f50b",
    "zog/archive_mirror/provider_credentials.py":"3b8bedf844288ed6eca006b52b3f6ea3e14cc7b8",
    "zog/archive_mirror/provider_fd_adapter.py":"74c67cdd8059d1f4d7d13319585596fe626bcddf",
    "archive_provider_signer_journal.py":"4fd77bd0acd859e77fc7d94d7ed1fc5d0de75156",
}


def verify_companions(runtime):
    selected={}
    for suffix,blob in CRITICAL.items():
        matches=[p for p in runtime if p.endswith("/"+suffix)]
        need(len(matches)==1,"missing or ambiguous reviewed companion")
        path=matches[0]
        raw=read_file(path,readonly=True)
        need(hashlib.sha256(raw).hexdigest()==runtime[path]
             and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw,
                              usedforsecurity=False).hexdigest()==blob,
             "reviewed companion bytes differ")
        selected[suffix[:-3].replace("/",".")]=path
    return selected


def verify_loaded(runtime,companions=None):
    for name,path in (companions or {}).items():
        if name in sys.modules:
            need(getattr(sys.modules[name],"__file__",None)==path,"foreign companion import")
    for module in tuple(sys.modules.values()):
        path=getattr(module,"__file__",None)
        if path:
            need(str(Path(path).resolve()) in runtime,"unapproved imported module")
    for line in Path("/proc/self/maps").read_text().splitlines():
        row=line.split(maxsplit=5)
        if len(row)==6 and row[5].startswith("/"):
            need(row[5] in runtime,"unapproved mapped runtime file")


def protect_memory():
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(4,0,0,0,0)==0 and libc.prctl(3,0,0,0,0)==0,"dumpable process")
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    need(libc.prctl(38,1,0,0,0)==0,"cannot set no_new_privs")


def harden():
    """Irreversible process protection before key access; fail closed."""
    protect_memory()
    # Resolve libseccomp from the trusted OS; no external executable.
    sec=ctypes.CDLL("libseccomp.so.2",use_errno=True)
    sec.seccomp_init.argtypes=[ctypes.c_uint32]
    sec.seccomp_init.restype=ctypes.c_void_p
    sec.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p]
    sec.seccomp_syscall_resolve_name.restype=ctypes.c_int
    sec.seccomp_rule_add.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint]
    sec.seccomp_load.argtypes=[ctypes.c_void_p]
    sec.seccomp_release.argtypes=[ctypes.c_void_p]
    ctx=sec.seccomp_init(0x7fff0000)
    need(ctx,"cannot initialize syscall filter")
    try:
        for name in ("clone","clone3","fork","vfork","execve","execveat","ptrace",
                     "process_vm_readv","process_vm_writev","mount","umount2","setns","unshare",
                     "bpf","open_by_handle_at","pidfd_getfd","io_uring_setup",
                     "socket","socketpair","connect","accept","accept4","listen","bind",
                     "sendmsg","recvmsg"):
            nr=sec.seccomp_syscall_resolve_name(name.encode())
            need(nr>=0 and sec.seccomp_rule_add(ctx,0x00050000|errno.EPERM,nr,0)==0,
                 "cannot install syscall refusal")
        need(sec.seccomp_load(ctx)==0,"cannot load syscall filter")
    finally:
        sec.seccomp_release(ctx)


MANAGER_KEYS=("Id","MainPID","InvocationID","ControlGroup","FragmentPath",
              "DropInPaths","ExecStart","User","Group","PrivateMounts",
              "PrivateNetwork","NoNewPrivileges","CapabilityBoundingSet",
              "ProtectSystem","ReadWritePaths","LoadState")


def verify_manager(unit,process,selected,systemctl_sha256,state_path):
    """Actual manager readback before key access, never a caller-written PID.

    The independently approved grant pins the stable effective unit properties
    and the dynamic invocation. The trusted supervisor must fence manager
    reloads and all authority writers until this one operation terminates.
    """
    sha(systemctl_sha256)
    need(file_hash(SYSTEMCTL)==systemctl_sha256,"trusted manager tool differs")
    result=subprocess.run([SYSTEMCTL,"--no-pager","--all","show",
            "--property="+",".join(MANAGER_KEYS),SERVICE],
            check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            text=True,timeout=10,env={"PATH":"/usr/bin:/bin","LANG":"C"})
    values={}
    for line in result.stdout.splitlines():
        k,sep,v=line.partition("=")
        need(sep and k not in values,"invalid manager readback")
        values[k]=v
    exact(values," ".join(MANAGER_KEYS))
    need(values==selected and values["Id"]==SERVICE
         and values["MainPID"]==str(process["pid"])
         and values["InvocationID"]==process["invocation_id"]
         and values["ControlGroup"] and ("0::"+values["ControlGroup"]+"\n")==process["cgroup"]
         and values["FragmentPath"]==unit and values["DropInPaths"]==""
         and values["User"]==values["Group"]=="root"
         and values["PrivateMounts"]==values["PrivateNetwork"]==values["NoNewPrivileges"]=="yes"
         and values["CapabilityBoundingSet"]=="cap_dac_override"
         and values["ProtectSystem"]=="strict" and values["LoadState"]=="loaded"
         and values["ReadWritePaths"].split()==[state_path],
         "effective manager selection differs")
    return True


def load_selection():
    raw=read_file(APPROVAL,private=True)
    selected=json.loads(raw,object_pairs_hook=unique)
    approval=read_file(APPROVAL_DIGEST,private=True,limit=65).decode("ascii").strip()
    sha(approval)
    need(canonical(selected)==raw and hashlib.sha256(raw).hexdigest()==approval,
         "independent supervisor selection differs")
    return selected,approval


def recover_selected(selected, approved_sha256):
    """Internal fixed dispatch; production entry remains disabled.

    The manager/Host owner independently selects this exact process and
    approval from outside application storage. No caller-supplied callback.
    """
    exact(selected,"schema grant runtime_roots unit manager systemctl_sha256 backing owner_pin state_pin signer_pin public_key policy authority authority_file policy_file request_file delivery_file")
    need(selected["schema"]==SCHEMA and digest(selected)==approved_sha256,"supervisor selection differs")
    protect_memory()
    g=selected["grant"]
    pnow=proc_identity(os.getpid())
    expected=g["process"]
    need(all(pnow[k]==expected[k] for k in ("pid","starttime","boot_id","executable",
             "executable_sha256","cmdline_sha256","cgroup","invocation_id"))
         and pnow["uid"]==pnow["gid"]==[0,0,0,0]
         and expected["invocation_id"]==os.environ.get("INVOCATION_ID"),
         "wrong selected process")
    need(file_hash(selected["unit"])==g["unit_sha256"],"selected unit differs")
    verify_manager(selected["unit"],expected,selected["manager"],selected["systemctl_sha256"],
                   selected["state_pin"]["state"])
    def authority_files():
        need(read_file(selected["authority_file"],private=True)==canonical(selected["authority"]["signed_authorization"])
             and read_file(selected["policy_file"],private=True)==canonical(selected["policy"]),
             "current authority or policy replaced")
    authority_files()
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.flags.no_site,
         "trusted bootstrap flags required")
    verify_runtime(g["runtime"],selected["runtime_roots"])
    companions=verify_companions(g["runtime"])
    need(not any(name=="zog" or name.startswith("zog.") or name=="archive_provider_signer_journal" for name in sys.modules),
         "recovery code imported before admission")
    # The approved roots are selected before importing any recovery code.
    sys.path[:]=selected["runtime_roots"]
    # The trusted bootstrap selects the settings module; initialize its archive
    # application only after runtime admission, before provider model imports.
    import django
    django.setup()
    from zog.host_install import archive_ack_recovery_role as role
    from zog.host_install import archive_ack_recovery as journal
    from zog.host_install import archive_provider_receiver as receiver
    from zog.host_install.archive_state_lock_custody import StateLockCustody
    from zog.host_identify import archive_credentials as ac
    from zog.archive_mirror import application_publication_recovery, provider_credentials
    from zog.host_identify import credential_delivery
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    import archive_provider_signer_journal as signer_module
    harden()
    verify_loaded(g["runtime"],companions)
    # Only DAC_OVERRIDE is required for the app-owned original lock/data;
    # all other capabilities (including ptrace, SYS_ADMIN) must be absent.
    need(all(int(v,16)==(2 if k in ("CapEff","CapPrm","CapBnd") else 0)
             for k,v in g["process"]["capabilities"].items())
         and set(g["process"]["capabilities"])=={"CapEff","CapPrm","CapBnd","CapAmb","CapInh"},
         "unexpected selected capabilities")
    role.verify_role(g,digest(g),initial=True)
    pub=bytes.fromhex(selected["public_key"])
    need(len(pub)==32 and hashlib.sha256(pub).hexdigest()==g["public_key_sha256"],"foreign public key")
    p=selected["state_pin"]; sp=selected["signer_pin"]
    need(p["state"]==sp["state"] and p["backend"]==sp["backend"]
         and selected["policy"]["boot_id"]==expected["boot_id"],"foreign STATE or boot")
    # The signer itself checks actual held key-derived public identity before
    # producing a reservation or ACK; do not read the seed in the supervisor.
    def current():
        actual, approval=load_selection()
        need(approval==approved_sha256 and actual==selected,"live selection replaced")
        role.verify_role(g,digest(g))
        need(file_hash(selected["unit"])==g["unit_sha256"],"selected unit changed")
        authority_files()
        verify_loaded(g["runtime"],companions)
        backing(p["state"],selected["backing"])
    current()
    # Read the existing original envelopes only after role admission. The
    # supervisor selection contains paths and approved digests, NOT another
    # persisted copy of the secret delivery or a private signer seed.
    def original_envelope(name, expected_digest):
        path=Path(selected[name])
        state_path=Path(p["state"])
        need(path.is_relative_to(state_path) and path!=state_path
             and not path.is_relative_to(Path(sp["directory"]))
             and not path.is_relative_to(Path(p["app_lock"]).parent),
             "original envelope outside selected protected owner STATE")
        raw=read_file(path,private=True,expected_mount=backing(p["state"],selected["backing"]))
        value=json.loads(raw,object_pairs_hook=unique)
        need(canonical(value)==raw and digest(value)==expected_digest,
             "original protected envelope differs")
        return value
    request=original_envelope("request_file",g["original_request_sha256"])
    signed_delivery=original_envelope("delivery_file",g["original_delivery_sha256"])
    auth=dict(selected["authority"])
    auth["authority_public_key"]=Ed25519PublicKey.from_public_bytes(
        bytes.fromhex(auth["authority_public_key"]))
    auth["now"]=int(time.time())
    def live(policy,verified,kind):
        current()
        observed=ac.verify_provider_authorization(auth["signed_authorization"],
            auth["authority_public_key"],expected_issuer=auth["expected_issuer"],
            scope=auth["scope"],now=int(time.time()))
        need(observed==verified and kind=="installed" and observed["status"]=="approved",
             "current authority differs")
    def custody(**fds):
        current()
        mid=backing(p["state"],selected["backing"],held=fds["state_fd"])
        for name in ("directory_fd","lock_fd","key_fd","member_fd"):
            fd=fds[name]
            if fd is not None:
                need(mount_id(fd)==mid,"signer member backing differs")
    state=StateLockCustody(p,g["state_pin_sha256"],verify_backing=current)
    owner=receiver.OfflineArchiveReceiver(p["owner"],enabled=True)
    j=journal.ObservationJournal(owner,selected["owner_pin"],attester_public_key=pub,
                                  verify_custody=current,verify_live=live,custody=state)
    signer=signer_module.SignerJournal(sp["directory"],sp,g["signer_pin_sha256"],
                                       public_key=pub,verify_custody=custody)
    return role.run_selected(g,digest(g),jnl=j,signer=signer,policy=selected["policy"],
              authority=auth,request=request,signed_delivery=signed_delivery)


def main():
    # No production path until independent manager/runtime/backing and role
    # isolation integration is accepted. Never print selection or key bytes.
    if not LIVE_ACTIVATION:
        raise SystemExit("archive recovery supervisor native activation HOLD")
    need(len(sys.argv)==1,"arguments forbidden")
    protect_memory()
    selected,approval=load_selection()
    recover_selected(selected,approval)


if __name__=="__main__":
    main()
