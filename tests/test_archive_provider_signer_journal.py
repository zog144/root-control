"""Disposable root-owned signer journal and exact receiving-owner interop."""
import base64
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption
import subprocess

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("signer",ROOT/"tools/archive_provider_signer_journal.py")
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
pytestmark=pytest.mark.skipif(os.geteuid()!=0 or os.getegid()!=0,reason="actual root custody lane")


def create(path,key,transfer,check):
    public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    path.mkdir(mode=0o700)
    lock=path/s.LOCK
    lock.touch(mode=0o600)
    key_path=path/s.KEY
    key_path.write_bytes(key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
    key_path.chmod(0o600)
    pin=dict(schema=s.PIN_SCHEMA,directory=str(path),root=s.identity(path.stat()),
             state=str(path.parent),state_identity=s.identity(path.parent.stat()),
             backend="root-directory",key=s.identity(key_path.stat()),
             lock=s.identity(lock.stat()),attester_sha256=hashlib.sha256(public).hexdigest(),
             original_transfer_sha256=s.digest(transfer))
    def custody(**fds):
        assert s.identity(os.fstat(fds["state_fd"]))==pin["state_identity"]
        assert s.identity(os.fstat(fds["key_fd"]))==pin["key"]
        check(**fds)
    def journal():
        return s.SignerJournal(path,pin,s.digest(pin),public_key=public,verify_custody=custody)
    journal().initialize_fresh(verify_unused_key=lambda:None)
    return journal


@pytest.fixture
def fixture():
    with tempfile.TemporaryDirectory(dir="/root",prefix="zog-archive-signer-") as base:
        path=Path(base)/"signer"
        key=Ed25519PrivateKey.generate()
        public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        transfer=dict(request_id=str(uuid.uuid4()),delivery_id=str(uuid.uuid4()))
        policy={k:"fixture" for k in s.FIELDS}
        policy.update(credential_revision=1,authority_revision=1)
        authority=dict(revision=1,status="approved")
        owner=dict(phase="installing")
        gates=dict(custody=True,current=True,closed=set())
        def check(**fds):
            s.need(gates["custody"])
            if gates.get("observe"):gates["observe"](**fds)
        def live():s.need(gates["current"])
        def closed(nonce):s.need(nonce in gates["closed"])
        journal=create(path,key,transfer,check)
        def challenge(minimum=1,kind="installed"):
            return dict(nonce=str(uuid.uuid4()),kind=kind,policy_sha256=s.digest(policy),
                        authority_sha256=s.digest(authority),owner_sha256=s.digest(owner),
                        minimum_sequence=minimum)
        def sign(c,n):
            body=dict(schema="zog-archive-provider-native-ack-v1",kind=c["kind"],
                **policy,**transfer,sequence=n,fresh_nonce=c["nonce"],
                witness=dict(status=c["kind"],installed_bytes_verified=c["kind"]=="installed"))
            return dict(body,signature_ed25519=base64.b64encode(
                key.sign(s.DOMAIN+s.canonical(body))).decode("ascii"))
        def attest(c,witness=None):
            return journal().attest(challenge=c,policy=policy,authority=authority,
                owner_ledger=owner,original_transfer=transfer,verify_context=live,
                verify_previous_closed=closed,witness=witness or (lambda n:sign(c,n)))
        yield SimpleNamespace(path=path,journal=journal,gates=gates,challenge=challenge,
                              attest=attest,sign=sign)


def test_durable_reservation_precedes_witness_and_rejects_nonce_reuse(fixture):
    f=fixture;c=f.challenge(4)
    def witness(n):
        assert n==4
        state=json.loads((f.path/s.NAME).read_bytes())
        assert state["high_water"]==4 and state["events"][-1]["ack"] is None
        return f.sign(c,n)
    ack=f.attest(c,witness)
    assert ack["sequence"]==4
    assert f.journal().inspect()["events"]==[dict(nonce=c["nonce"],sequence=4,signed=True)]
    with pytest.raises(s.SignerHold):f.attest(c)
    fresh=f.challenge()
    with pytest.raises(s.SignerHold):f.attest(fresh)
    f.gates["closed"].add(c["nonce"])
    assert f.attest(fresh)["sequence"]==5


@pytest.mark.parametrize("phase",["reservation","signature"])
@pytest.mark.parametrize("after",[False,True])
def test_fork_loss_at_publication(fixture,phase,after):
    f=fixture;c=f.challenge()
    pid=os.fork()
    if pid==0:
        original=os.replace
        count=0
        def interrupted(src,dst,*args,**kwargs):
            nonlocal count
            if dst==s.NAME:
                count+=1
                selected=count==(1 if phase=="reservation" else 2)
                if selected and not after:os._exit(73)
                original(src,dst,*args,**kwargs)
                if selected and after:os._exit(73)
            else:original(src,dst,*args,**kwargs)
        os.replace=interrupted
        try:f.attest(c)
        except BaseException:os._exit(74)
        os._exit(75)
    _,status=os.waitpid(pid,0)
    assert os.waitstatus_to_exitcode(status)==73
    if not after:
        with pytest.raises(s.SignerHold):f.journal().inspect()
        # In the real adapter this callback validates the exact durable
        # receiver challenge and independent context; fixture checks IDs.
        def approve(event):
            assert event["challenge"]==c
            assert (event["ack"] is not None)==(phase=="signature")
        f.journal().recover_publication(verify_pending_transition=approve)
    observed=f.journal().inspect()
    assert observed["high_water"]==1
    assert observed["events"]==[dict(nonce=c["nonce"],sequence=1,signed=phase=="signature")]
    with pytest.raises(s.SignerHold):f.attest(c)
    f.gates["closed"].add(c["nonce"])
    assert f.attest(f.challenge())["sequence"]==2


@pytest.mark.parametrize("fault",["lost-witness","wrong-signature","changed-authority"])
def test_burn_sequence_on_uncertain_signing(fixture,fault):
    f=fixture;c=f.challenge()
    def witness(n):
        if fault=="lost-witness":raise OSError("lost signer")
        ack=f.sign(c,n)
        if fault=="wrong-signature":ack["signature_ed25519"]=base64.b64encode(b"x"*64).decode()
        else:f.gates["current"]=False
        return ack
    with pytest.raises((s.SignerHold,OSError)):f.attest(c,witness)
    f.gates["current"]=True
    assert f.journal().inspect()["events"]==[dict(nonce=c["nonce"],sequence=1,signed=False)]
    f.gates["closed"].add(c["nonce"])
    assert f.attest(f.challenge())["sequence"]==2


@pytest.mark.parametrize("fault",["lock","missing","partial","custody","busy","highwater"])
def test_no_reset_or_substitution(fixture,fault):
    f=fixture
    c=f.challenge()
    f.attest(c)
    hold=None
    if fault=="lock":
        (f.path/s.LOCK).rename(f.path/"retained")
        (f.path/s.LOCK).touch(mode=0o600)
    elif fault=="missing":(f.path/s.NAME).unlink()
    elif fault=="partial":
        (f.path/s.TEMP).write_bytes(b"{")
        (f.path/s.TEMP).chmod(0o600)
        with pytest.raises((s.SignerHold,ValueError)):
            f.journal().recover_publication(verify_pending_transition=lambda _:None)
    elif fault=="custody":f.gates["custody"]=False
    elif fault=="busy":
        hold=os.open(f.path/s.LOCK,os.O_RDWR);fcntl.flock(hold,fcntl.LOCK_EX)
    else:
        path=f.path/s.NAME
        state=json.loads(path.read_bytes());state["high_water"]=0
        path.write_bytes(s.canonical(state))
    try:
        with pytest.raises((s.SignerHold,OSError)):f.journal().inspect()
    finally:
        if hold is not None:os.close(hold)


def test_exact_owner_app_signer_lock_order_and_fresh_nonce(monkeypatch):
    """Actual installer journal and app lock, synthetic signer and backing."""
    if not os.environ.get("ZOG_ARCHIVE_RECOVERY_COMPANION"):
        pytest.skip("exact companion lane")
    companion=Path(os.environ["ZOG_ARCHIVE_RECOVERY_COMPANION"])
    sys.path.insert(0,str(companion/"tests"))
    import test_archive_ack_recovery as companion_test
    key=Ed25519PrivateKey.generate()
    monkeypatch.setattr(companion_test,"Ed25519PrivateKey",SimpleNamespace(generate=lambda:key))
    make_target=companion_test.make_target
    from zog.host_install import archive_state_lock_custody as custody
    from zog.host_install import archive_ack_recovery as journal
    with tempfile.TemporaryDirectory(dir="/root",prefix="zog-archive-join-") as base:
        root=Path(base);state=root/"state";state.mkdir(mode=0o755)
        t=make_target(state)
        app=state/"app";app.mkdir(mode=0o700);os.chown(app,993,993)
        lock=app/"original.lock";lock.touch(mode=0o600);os.chown(lock,993,993)
        paths={str(p) for leaf in (t.path,lock) for p in (leaf,*leaf.parents)}
        pin=dict(schema=1,state=str(state),backend="root-directory",owner=str(t.path),
            app_lock=str(lock),app_uid=993,app_gid=993,
            identities={p:custody.identity(os.lstat(p)) for p in paths})
        c=custody.StateLockCustody(pin,journal.digest(pin),verify_backing=lambda:None)
        j=t.journal(c)
        ledger=json.loads(t.ledger.read_bytes())
        transfer=ledger["original_ack_evidence"][t.req["request_id"]]["transfer"]
        signer=create(root/"signer",key,transfer,lambda **_:None)
        j.initialize_fresh(verify_unused_signer=t.unused)
        def observe(ch,loss=False):
            def guard():
                # Direct read of the already-held owner state: no second
                # acquisition of the owner/app locks in the signer callback.
                value=json.loads((t.path/journal.NAME).read_bytes())
                assert value["events"][-1]["challenge"]==ch
                assert value["events"][-1]["status"]=="pending"
                assert json.loads(t.ledger.read_bytes())==ledger
                for path in (t.path,t.path/"archive-provider.lock",lock):
                    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
                    try:
                        with pytest.raises(BlockingIOError):
                            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    finally:os.close(fd)
            def closed(nonce):
                value=json.loads((t.path/journal.NAME).read_bytes())
                assert any(e["challenge"]["nonce"]==nonce and
                           e["status"] in ("retired","accepted") for e in value["events"])
            def witness(number):
                if loss:raise OSError("lost witness")
                return t.sign(ch,number)
            return signer().attest(challenge=ch,policy=t.opts["policy"],authority=t.auth,
                       owner_ledger=ledger,original_transfer=transfer,verify_context=guard,
                       verify_previous_closed=closed,witness=witness)
        assert j.observe(**t.opts,attest=observe)["last_accepted"]==1
        with pytest.raises(OSError):j.observe(**t.opts,attest=lambda ch:observe(ch,True))
        assert j.inspect()["pending_nonce"]
        assert signer().inspect()["high_water"]==2
        j.retire_pending()
        assert j.observe(**t.opts,attest=observe)["last_accepted"]==3
        t.unchanged()


@pytest.mark.parametrize("recovery",[False,True])
def test_equivalent_temporary_inode_substitution_refused(fixture,monkeypatch,recovery):
    f=fixture;c=f.challenge()
    if recovery:
        original=os.replace
        with monkeypatch.context() as m:
            def interrupt(src,dst,*args,**kwargs):
                if dst==s.NAME:raise OSError("before rename")
                return original(src,dst,*args,**kwargs)
            m.setattr(os,"replace",interrupt)
            with pytest.raises(OSError):f.attest(c)
    sync=os.fsync
    switched=False
    def substitute(fd):
        nonlocal switched
        sync(fd)
        temp=f.path/s.TEMP
        if not switched and temp.exists() and os.fstat(fd).st_ino==temp.stat().st_ino:
            switched=True
            replacement=f.path/"replacement"
            replacement.write_bytes(temp.read_bytes());replacement.chmod(0o600)
            os.replace(replacement,temp)
    monkeypatch.setattr(os,"fsync",substitute)
    with pytest.raises(s.SignerHold):
        if recovery:f.journal().recover_publication(verify_pending_transition=lambda _:None)
        else:f.attest(c)
    assert switched
    assert json.loads((f.path/s.NAME).read_bytes())["high_water"]==0
    assert (f.path/s.TEMP).exists()


def test_same_synced_descriptor_survives_rename_and_parent_barrier(fixture,monkeypatch):
    f=fixture;seen=[];synced=set();real=os.fsync
    def track(fd):
        synced.add((fd,os.fstat(fd).st_ino));real(fd)
    def observe(**fds):
        if fds["member_name"] is not None:
            member=fds["member_fd"]
            seen.append((fds["member_name"],member,os.fstat(member).st_ino))
    f.gates["observe"]=observe
    monkeypatch.setattr(os,"fsync",track)
    f.attest(f.challenge())
    for name,fd,ino in seen:
        if name==s.TEMP and (fd,ino) in synced:
            assert (s.NAME,fd,ino) in seen
    assert any(name==s.TEMP and (fd,ino) in synced for name,fd,ino in seen)


@pytest.mark.parametrize("name",[s.KEY,s.LOCK,s.NAME])
def test_actual_descriptor_backing_refusal(fixture,name):
    f=fixture
    if name==s.KEY:
        (f.path/name).write_bytes(b"x"*32)
    else:
        def observe(**fds):
            if name==s.LOCK or fds["member_name"]==s.NAME:raise s.SignerHold("backing refused")
        f.gates["observe"]=observe
    with pytest.raises(s.SignerHold):f.journal().inspect()


@pytest.mark.skipif(os.environ.get("ZOG_ARCHIVE_SIGNER_MOUNTS")!="1",
                    reason="separate private namespace mount lane")
@pytest.mark.parametrize("name",[s.KEY,s.LOCK,s.NAME,s.TEMP,"directory"])
def test_same_device_bind_substitution(fixture,name,monkeypatch):
    f=fixture
    if name==s.TEMP:
        with monkeypatch.context() as m:
            real=os.replace
            def interrupt(src,dst,*args,**kwargs):
                if dst==s.NAME:raise OSError("before rename")
                return real(src,dst,*args,**kwargs)
            m.setattr(os,"replace",interrupt)
            with pytest.raises(OSError):f.attest(f.challenge())
    path=f.path if name=="directory" else f.path/name
    original=path.stat()
    subprocess.run(["mount","--bind",str(path),str(path)],check=True)
    try:
        assert (path.stat().st_dev,path.stat().st_ino)==(original.st_dev,original.st_ino)
        with pytest.raises((s.SignerHold,OSError)):
            if name==s.TEMP:f.journal().recover_publication(verify_pending_transition=lambda _:None)
            else:f.journal().inspect()
    finally:subprocess.run(["umount",str(path)],check=True)
