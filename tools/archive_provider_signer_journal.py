"""Offline independent archive signer sequence custody; no native dispatch.

Caller must hold the selected owner directory, owner lock, then app lock.
The signer lock is acquired last. Never acquire any owner/app lock from
the signer. A dedicated independently pinned key is exclusive to this
fresh original transfer and this journal. No reuse of an old signer key
or reconstruction of missing history.
"""
from contextlib import contextmanager
import base64
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

LIVE_ACTIVATION = False
SCHEMA = "zog-archive-signer-reservations-v1"
PIN_SCHEMA = "zog-archive-signer-pin-v2"
KEY = "signer-key.raw"
NAME = "signer-sequences.json"
LOCK = "signer.lock"
TEMP = "." + NAME + ".pending"
MAX_EVENTS = 32
MAX_SEQUENCE = (1 << 63) - 1
LIMIT = 256 * 1024
DOMAIN = b"zog-archive-provider-native-ack-v1\0"
FIELDS = ("host_id", "registry_id", "scope_id", "installation_id",
          "state_volume_id", "boot_id", "invocation_id", "credential_revision",
          "authority_revision", "app_source_sha256")


class SignerHold(ValueError):
    pass


def need(ok):
    if not ok:
        raise SignerHold("independent archive signer recovery unresolved")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def exact(value, fields):
    need(type(value) is dict and set(value) == set(fields.split()))


def sha(value):
    need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}",value))


def uuid_text(value):
    need(type(value) is str and str(uuid.UUID(value)) == value)


def sequence(value, *, allow_zero=False):
    need(type(value) is int and (0 if allow_zero else 1) <= value <= MAX_SEQUENCE)


def identity(st):
    return [st.st_dev, st.st_ino]


def protected(st, *, directory=False):
    need((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
         and (st.st_uid,st.st_gid)==(0,0) and
         stat.S_IMODE(st.st_mode)==(0o700 if directory else 0o600)
         and (directory or st.st_nlink==1))


def mount_id(fd):
    with open("/proc/self/fdinfo/"+str(fd),encoding="ascii") as stream:
        rows=[line.split()[1] for line in stream if line.startswith("mnt_id:")]
    need(len(rows)==1 and rows[0].isdigit())
    return int(rows[0])


def _open_dir(path, *, private=True):
    need(path.is_absolute() and path!=Path("/") and ".." not in path.parts)
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        for part in path.parts[1:]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|
                          os.O_CLOEXEC,dir_fd=fd)
            os.close(fd)
            fd=child
            st=os.fstat(fd)
            need(stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid)==(0,0)
                 and not st.st_mode&0o7022)
        if private:protected(os.fstat(fd),directory=True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _unique(items):
    result={}
    for k,v in items:
        need(k not in result)
        result[k]=v
    return result


def _named(fd,name,member):
    before=os.fstat(member)
    protected(before)
    need(before.st_dev==os.fstat(fd).st_dev and mount_id(member)==mount_id(fd))
    named=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        protected(os.fstat(named))
        need(identity(os.fstat(named))==identity(before) and mount_id(named)==mount_id(member))
    finally:os.close(named)
    return before


def _member_value(fd,name,member,guard,*,sync=False):
    guard(member,name)
    before=_named(fd,name,member)
    need(0<before.st_size<=LIMIT)
    data=os.pread(member,LIMIT+1,0)
    if sync:os.fsync(member)
    fingerprint=lambda st:(identity(st),st.st_mode,st.st_uid,st.st_gid,
                           st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    guard(member,name)
    need(len(data)==before.st_size and fingerprint(before)==
         fingerprint(_named(fd,name,member)))
    value=json.loads(data,object_pairs_hook=_unique)
    need(canonical(value)==data)
    return value


def _read(fd,name,guard,*,sync=False):
    try:
        member=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|
                       os.O_CLOEXEC,dir_fd=fd)
    except FileNotFoundError:
        return None
    try:return _member_value(fd,name,member,guard,sync=sync)
    finally:os.close(member)


def _absent(fd,name):
    try:
        os.stat(name,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:
        return
    raise SignerHold("unexpected signer publication evidence")


class SignerJournal:
    """Trusted host-side primitive; no CLI, service, key export or transport.

    verify_custody must reestablish independently approved persistent
    backing, protected path and unique key/journal selection from actual
    held state_fd, directory_fd, lock_fd, key_fd and optional member_fd/name.
    The adapter must use the approved held key descriptor for signing; this
    primitive checks its derived public key and verifies the witness output.
    A zero-argument or v1 custody approval is not accepted. The context
    observer must check live owner/app locks, original transfer, current
    authority and exact durable pending challenge; all callbacks raise on
    disagreement. This module supplies the disk sequence invariant, not
    native admission or proof that the caller holds those other locks.
    """
    def __init__(self,directory,pin,approved_sha256,*,public_key,verify_custody):
        exact(pin,"schema directory root lock key state state_identity backend attester_sha256 original_transfer_sha256")
        need(pin["schema"]==PIN_SCHEMA and digest(pin)==approved_sha256
             and type(pin["directory"]) is str and pin["directory"]==str(directory)
             and str(Path(pin["directory"]))==pin["directory"])
        state=Path(pin["state"])
        need(type(pin["state"]) is str and str(state)==pin["state"] and state.is_absolute()
             and state!=Path("/") and ".." not in state.parts
             and Path(directory).is_relative_to(state) and Path(directory)!=state
             and pin["backend"] in ("root-directory","partition"))
        for k in ("root","lock","key","state_identity"):
            need(type(pin[k]) is list and len(pin[k])==2 and
                 all(type(n) is int and n>=0 for n in pin[k]) and pin[k][1]>0)
        sha(pin["attester_sha256"])
        sha(pin["original_transfer_sha256"])
        need(type(public_key) is bytes and len(public_key)==32 and
             hashlib.sha256(public_key).hexdigest()==pin["attester_sha256"]
             and callable(verify_custody))
        self.path=Path(directory)
        self.state=state
        self.public=public_key
        self.pin=copy.deepcopy(pin)
        self.key=Ed25519PublicKey.from_public_bytes(public_key)
        self.custody=verify_custody

    @contextmanager
    def _locked(self):
        state=_open_dir(self.state,private=False)
        fd=lock=key=None
        try:
            fd=_open_dir(self.path)
            lock=os.open(LOCK,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|
                         os.O_CLOEXEC,dir_fd=fd)
            key=os.open(KEY,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|
                        os.O_CLOEXEC,dir_fd=fd)
            protected(os.fstat(lock))
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            def guard(member=None,name=None):
                # The independently selected native observer MUST authenticate
                # these actual held descriptors and stable backing, not reopen
                # a different path or infer persistence from st_dev alone.
                self.custody(state_fd=state,directory_fd=fd,lock_fd=lock,key_fd=key,
                             member_fd=member,member_name=name)
                st=os.fstat(state)
                need(stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid)==(0,0)
                     and not st.st_mode&0o7022)
                protected(os.fstat(fd),directory=True)
                need(identity(os.fstat(state))==self.pin["state_identity"]
                     and identity(os.fstat(fd))==self.pin["root"]
                     and identity(_named(fd,LOCK,lock))==self.pin["lock"]
                     and identity(_named(fd,KEY,key))==self.pin["key"]
                     and mount_id(fd)==mount_id(state))
                system_root=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
                try:need((mount_id(state)==mount_id(system_root))==
                         (self.pin["backend"]=="root-directory"))
                finally:os.close(system_root)
                for path,held in ((self.state,state),(self.path,fd)):
                    current=_open_dir(path,private=path!=self.state)
                    try:need(identity(os.fstat(current))==identity(os.fstat(held))
                             and mount_id(current)==mount_id(held))
                    finally:os.close(current)
                before=_named(fd,KEY,key)
                need(before.st_size==32)
                raw=os.pread(key,33,0)
                need(len(raw)==32 and Ed25519PrivateKey.from_private_bytes(raw)
                     .public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)==self.public)
                after=_named(fd,KEY,key)
                need((before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                     (after.st_size,after.st_mtime_ns,after.st_ctime_ns))
                if member is not None:
                    need(name in (NAME,TEMP))
                    _named(fd,name,member)
                need(set(os.listdir(fd))<={LOCK,KEY,NAME,TEMP})
            guard()
            yield fd,guard
            guard()
        finally:
            for item in (key,lock,fd,state):
                if item is not None:os.close(item)

    def _validate_ack(self,ack,event):
        expected=event["payload"]
        exact(ack," ".join((*expected,"signature_ed25519")))
        need({k:v for k,v in ack.items() if k!="signature_ed25519"}==expected
             and canonical({k:v for k,v in ack.items() if k!="signature_ed25519"})
             ==canonical(expected))
        try:
            signature=base64.b64decode(ack["signature_ed25519"],validate=True)
            need(base64.b64encode(signature).decode("ascii")==ack["signature_ed25519"])
            self.key.verify(signature,DOMAIN+canonical(expected))
        except (ValueError,TypeError,InvalidSignature) as exc:
            raise SignerHold("invalid independent signer output") from exc

    def _validate(self,value):
        exact(value,"schema pin_sha256 high_water events")
        need(value["schema"]==SCHEMA and value["pin_sha256"]==digest(self.pin)
             and type(value["events"]) is list and len(value["events"])<=MAX_EVENTS)
        high=0
        nonces=set()
        for event in value["events"]:
            exact(event,"challenge payload ack")
            challenge=event["challenge"]
            exact(challenge,"nonce kind policy_sha256 authority_sha256 owner_sha256 minimum_sequence")
            uuid_text(challenge["nonce"])
            need(challenge["nonce"] not in nonces and challenge["kind"] in ("installed","revoked"))
            nonces.add(challenge["nonce"])
            for key in ("policy_sha256","authority_sha256","owner_sha256"):
                sha(challenge[key])
            sequence(challenge["minimum_sequence"])
            payload=event["payload"]
            exact(payload,"schema kind "+" ".join(FIELDS)+" request_id delivery_id sequence fresh_nonce witness")
            sequence(payload["sequence"])
            need(payload["sequence"]==max(high+1,challenge["minimum_sequence"])
                 and payload["schema"]=="zog-archive-provider-native-ack-v1"
                 and payload["kind"]==challenge["kind"]
                 and payload["fresh_nonce"]==challenge["nonce"]
                 and payload["witness"]=={"status":challenge["kind"],
                     "installed_bytes_verified":challenge["kind"]=="installed"})
            for key in ("request_id","delivery_id"):
                uuid_text(payload[key])
            if event["ack"] is not None:
                self._validate_ack(event["ack"],event)
            high=payload["sequence"]
        sequence(value["high_water"],allow_zero=True)
        need(value["high_water"]==high)
        return value

    def _load(self,fd,guard,*,sync=False):
        _absent(fd,TEMP)
        value=_read(fd,NAME,guard,sync=sync)
        need(value is not None)
        return self._validate(value)

    def _finish_publication(self,fd,guard,member,value,before):
        # Hold the SAME fsynced open file description through publication.
        # Exact byte comparisons are against this descriptor, not a later
        # reopen that might refer to an equivalent substituted inode.
        need(_member_value(fd,TEMP,member,guard,sync=True)==value)
        guard(member,TEMP)
        need(_read(fd,NAME,guard)==before)
        guard(member,TEMP)
        need(_member_value(fd,TEMP,member,guard)==value)
        os.replace(TEMP,NAME,src_dir_fd=fd,dst_dir_fd=fd)
        need(_member_value(fd,NAME,member,guard)==value)
        os.fsync(fd)
        need(_member_value(fd,NAME,member,guard)==value)
        _absent(fd,TEMP)
        guard(member,NAME)

    def _publish(self,fd,guard,value,*,before):
        self._validate(value)
        guard()
        need(_read(fd,NAME,guard)==before)
        raw=canonical(value)
        need(len(raw)<=LIMIT)
        member=os.open(TEMP,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|
                       os.O_CLOEXEC,0o600,dir_fd=fd)
        try:
            guard(member,TEMP)
            view=memoryview(raw)
            while view:
                written=os.write(member,view)
                need(written>0)
                view=view[written:]
            self._finish_publication(fd,guard,member,value,before)
        finally:os.close(member)

    def initialize_fresh(self,*,verify_unused_key):
        need(callable(verify_unused_key))
        with self._locked() as (fd,guard):
            _absent(fd,NAME)
            _absent(fd,TEMP)
            verify_unused_key()
            self._publish(fd,guard,dict(schema=SCHEMA,pin_sha256=digest(self.pin),
                                        high_water=0,events=[]),before=None)

    def inspect(self):
        """No signature is returned as a replay token, even if durable."""
        with self._locked() as (fd,guard):
            value=self._load(fd,guard,sync=True)
            os.fsync(fd)
            guard()
            return dict(high_water=value["high_water"],
                events=[dict(nonce=e["challenge"]["nonce"],
                             sequence=e["payload"]["sequence"],
                             signed=e["ack"] is not None) for e in value["events"]],
                native_accepted=False)

    def recover_publication(self,*,verify_pending_transition):
        """Resume only a complete exact pre-rename successor under owner proof.

        The callback independently checks the pending challenge's disposition,
        original context and proposed transition under the original guards.
        Incomplete, foreign, or initial-publication evidence remains HOLD.
        No signature is returned. No guessing/resetting sequence.
        """
        need(callable(verify_pending_transition))
        with self._locked() as (fd,guard):
            member=os.open(TEMP,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|
                           os.O_CLOEXEC,dir_fd=fd)
            try:
                current=_read(fd,NAME,guard,sync=True)
                candidate=_member_value(fd,TEMP,member,guard)
                need(current is not None)
                self._validate(current)
                self._validate(candidate)
                a,b=current["events"],candidate["events"]
                reservation=(len(b)==len(a)+1 and b[:-1]==a and b[-1]["ack"] is None)
                signed=(len(a)>0 and len(b)==len(a) and b[:-1]==a[:-1]
                        and a[-1]["ack"] is None and b[-1]["ack"] is not None
                        and {k:v for k,v in b[-1].items() if k!="ack"}
                        =={k:v for k,v in a[-1].items() if k!="ack"})
                need(reservation or signed)
                verify_pending_transition(copy.deepcopy(b[-1]))
                self._finish_publication(fd,guard,member,candidate,current)
            finally:os.close(member)

    def attest(self,*,challenge,policy,authority,owner_ledger,original_transfer,
               verify_context,verify_previous_closed,witness):
        """Reserve before witness/signature; return only durable signed result.

        One attempt per nonce; uncertain reservations are burned, not retried.
        Receiver explicitly retires old pending nonce before fresh challenge.
        Current authority and retained original delivery validation remain the
        independent witness's responsibility. No network or credential write.
        """
        need(all(callable(x) for x in (verify_context,verify_previous_closed,witness)))
        exact(challenge,"nonce kind policy_sha256 authority_sha256 owner_sha256 minimum_sequence")
        uuid_text(challenge["nonce"])
        sequence(challenge["minimum_sequence"])
        need(challenge["kind"] in ("installed","revoked")
             and challenge["policy_sha256"]==digest(policy)
             and challenge["authority_sha256"]==digest(authority)
             and challenge["owner_sha256"]==digest(owner_ledger)
             and digest(original_transfer)==self.pin["original_transfer_sha256"])
        with self._locked() as (fd,guard):
            value=self._load(fd,guard,sync=True)
            # Visible old reservation or signed record after failed parent sync
            # must be made durable before selecting the next sequence.
            os.fsync(fd)
            guard()
            need(len(value["events"])<MAX_EVENTS and
                 all(e["challenge"]["nonce"]!=challenge["nonce"] for e in value["events"]))
            if value["events"]:
                verify_previous_closed(value["events"][-1]["challenge"]["nonce"])
            verify_context()
            number=max(value["high_water"]+1,challenge["minimum_sequence"])
            sequence(number)
            kind=challenge["kind"]
            payload=dict(schema="zog-archive-provider-native-ack-v1",kind=kind,
                **{k:policy[k] for k in FIELDS},request_id=original_transfer["request_id"],
                delivery_id=original_transfer["delivery_id"],sequence=number,
                fresh_nonce=challenge["nonce"],
                witness=dict(status=kind,installed_bytes_verified=kind=="installed"))
            event=dict(challenge=copy.deepcopy(challenge),payload=payload,ack=None)
            before=copy.deepcopy(value)
            value["high_water"]=number
            value["events"].append(event)
            self._publish(fd,guard,value,before=before)
            verify_context()
            ack=witness(number)
            self._validate_ack(ack,event)
            verify_context()
            before=copy.deepcopy(value)
            event["ack"]=copy.deepcopy(ack)
            self._publish(fd,guard,value,before=before)
            verify_context()
            guard()
            return ack
