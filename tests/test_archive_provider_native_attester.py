"""Source-only tests with synthetic bytes and ephemeral attester key."""
import base64
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("archive_attester", ROOT /
    "tools/archive_provider_native_attester.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@pytest.fixture
def fixture(tmp_path):
    # This source suite is executed as the nonroot CI user; the app owns files.
    if os.geteuid() == 0 or os.getegid() == 0:
        pytest.skip("requires nonroot source fixture")
    tmp_path.chmod(0o700)
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw,
                                        serialization.PublicFormat.Raw)
    uid = lambda: str(uuid.uuid4())
    selected = dict(consumer="archive-mirror", purpose="archive-mirror-upstream-fetch",
        host_id=uid(), host_fingerprint="a"*64, installation_id=uid(),
        state_volume_id=uid(), registry_id="registry", scope_id="b"*64,
        credential_id="archive-provider-"+"b"*32, credential_revision=1,
        provider_id="provider", provider_origin="https://example.invalid",
        provider_role="mirror", role_revision=1, collections=["test"], operations=["fetch"])
    policy = {k: selected[k] for k in ("consumer", "purpose", "host_id",
              "registry_id", "scope_id", "installation_id", "state_volume_id",
              "credential_revision")}
    policy.update(schema="zog-archive-provider-protected-ipc-policy-v1",
                  authority_revision=1, app_uid=os.geteuid(), app_gid=os.getegid(),
                  app_pid=os.getpid(), app_source_sha256="sha256:"+"c"*64,
                  boot_id=uid(), invocation_id=uid())
    auth = {**{k: selected[k] for k in (*v.IDENTITY_FIELDS, "credential_id",
                                          "consumer", "purpose")},
            "authorization_id": uid(), "revision": 1, "credential_revision": 1,
            "status": "approved"}
    transfer = {k: policy[k] for k in ("host_id", "registry_id", "scope_id",
                "installation_id", "state_volume_id", "boot_id", "invocation_id",
                "credential_revision", "authority_revision", "purpose", "consumer")}
    transfer.update(schema="zog-archive-provider-fd-handoff-v1", action="deliver",
                    request_id=uid(), delivery_id=uid())
    delivery = {k: transfer[k] for k in ("request_id", "delivery_id", "credential_revision")}
    delivery.update(authorization_id=auth["authorization_id"], authorization_revision=1)
    canonical = {k: selected[k] for k in (*v.IDENTITY_FIELDS, "credential_id",
                                          "consumer", "purpose")}
    canonical.update(authorization_id=auth["authorization_id"],
                     authorization_revision=1, authorization_status="approved",
                     credential_revision=1, requests=[{
                         "request_id": transfer["request_id"],
                         "delivery_id": transfer["delivery_id"],
                         "credential_revision": 1, "authorization_revision": 1,
                         "status": "delivered"}])
    owner = dict(phase="installing", revoked=False, canonical=canonical,
                 request_id=transfer["request_id"], delivery_id=transfer["delivery_id"])
    data = b"synthetic-disposable-value"
    delivery.update(schema="zog-credential-delivery-v1",
                    credential_id=selected["credential_id"],
                    consumer=selected["consumer"], purpose=selected["purpose"],
                    secret_format="base64", secret=base64.b64encode(data).decode("ascii"))
    record = dict(v._installed_record(selected, auth, delivery), installed_at=1)
    stem = selected["scope_id"]
    def put(name, value):
        path = tmp_path / (stem + name)
        path.write_bytes(value)
        path.chmod(0o600)
        return path
    put(".json", v._canonical(record))
    put(".secret", data)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd, put, dict(policy=policy, selected=selected, original_transfer=transfer,
            authorization=auth, verified_delivery=delivery,
            owner_ledger=owner, nonce=uid(), sequence=1, signing_key=key,
            independent_pin=hashlib.sha256(pub).hexdigest())
    finally:
        os.close(fd)


def verify(ack, key):
    import base64
    value = {k: x for k, x in ack.items() if k != "signature_ed25519"}
    key.public_key().verify(base64.b64decode(ack["signature_ed25519"]),
                            v.ACK_DOMAIN + v._canonical(value))


def test_installation_readback_signs_exact_ack(fixture):
    fd, _, args = fixture
    ack = v.attest_installed(fd, **args)
    verify(ack, args["signing_key"])
    assert ack["witness"] == {"status": "installed", "installed_bytes_verified": True}
    assert ack["request_id"] == args["original_transfer"]["request_id"]
    assert ack["delivery_id"] == args["original_transfer"]["delivery_id"]
    assert base64.b64decode(args["verified_delivery"]["secret"]) not in v._canonical(ack)
    assert v.LIVE_ACTIVATION is False


@pytest.mark.parametrize("fault", ["bytes", "pending", "revoked", "pin", "owner", "mode", "link", "sync"])
def test_no_signature_on_uncertain_evidence(fixture, fault, monkeypatch):
    fd, put, args = fixture
    if fault == "bytes":
        put(".secret", b"wrong")
    elif fault == "pending":
        put(".pending.json", b"{}")
    elif fault == "revoked":
        put(".revoked.json", b"{}")
    elif fault == "pin":
        args["independent_pin"] = "f"*64
    elif fault == "owner":
        args["owner_ledger"]["phase"] = "claimed"
    elif fault == "mode":
        put(".secret", base64.b64decode(args["verified_delivery"]["secret"])).chmod(0o644)
    elif fault == "link":
        path = put(".secret", base64.b64decode(args["verified_delivery"]["secret"]))
        path.unlink()
        path.symlink_to("missing")
    else:
        def fail(_):
            raise OSError("injected fsync failure")
        monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises((v.WitnessHold, OSError)):
        v.attest_installed(fd, **args)


def test_revocation_uses_current_authority_and_original_operation(fixture, monkeypatch):
    fd, put, args = fixture
    auth = dict(args.pop("authorization"), status="revoked", revision=2, revoked_at=2)
    secret = base64.b64decode(args.pop("verified_delivery")["secret"])
    args["policy"]["authority_revision"] = 2
    args["owner_ledger"].update(phase="revoked", revoked=True)
    args["owner_ledger"]["canonical"].update(authorization_status="revoked",
                                              authorization_revision=2)
    args["signed_revocation_verified"] = auth
    put(".revoked.json", v._canonical(v._revoked_record(args["selected"], auth)))
    original_read = v._read
    def read(fd, name, *a):
        assert not name.endswith(".secret")
        return original_read(fd, name, *a)
    monkeypatch.setattr(v, "_read", read)
    ack = v.attest_revoked(fd, **args)
    verify(ack, args["signing_key"])
    assert ack["authority_revision"] == 2
    assert ack["request_id"] == args["original_transfer"]["request_id"]
    assert args["original_transfer"]["authority_revision"] == 1
    assert ack["witness"] == {"status": "revoked", "installed_bytes_verified": False}
    assert secret not in v._canonical(ack)
    args["owner_ledger"]["revoked"] = False
    with pytest.raises(v.WitnessHold):
        v.attest_revoked(fd, **args)


def newer_approval(args):
    result = {**args, "policy":dict(args["policy"], authority_revision=2),
              "authorization":dict(args["authorization"], revision=2),
              "owner_ledger":copy.deepcopy(args["owner_ledger"])}
    result["owner_ledger"]["canonical"]["authorization_revision"] = 2
    return result


def test_newer_approval_observes_older_installation_without_retagging(fixture):
    fd, put, original = fixture
    args = newer_approval(original)
    stem = original["selected"]["scope_id"]
    def snapshot():
        return {suffix: (os.stat(stem+suffix, dir_fd=fd).st_ino,
                         v._read(fd, stem+suffix, args["policy"]["app_uid"],
                                 args["policy"]["app_gid"], 65536))
                for suffix in (".json", ".secret")}
    before = snapshot()
    original_transfer = copy.deepcopy(args["original_transfer"])
    original_delivery = copy.deepcopy(args["verified_delivery"])
    original_ledger = copy.deepcopy(args["owner_ledger"])
    signed = v.attest_installed(fd, **args)
    verify(signed, args["signing_key"])
    assert signed["authority_revision"] == 2
    assert signed["request_id"] == original_transfer["request_id"]
    assert signed["delivery_id"] == original_transfer["delivery_id"]
    assert args["original_transfer"] == original_transfer
    assert args["verified_delivery"] == original_delivery
    assert args["owner_ledger"] == original_ledger
    assert snapshot() == before
    assert v._json(before[".json"][1])["authorization_revision"] == 1


@pytest.mark.parametrize("fault", ["foreign-binding", "foreign-credential", "foreign-auth",
    "stale-ledger", "retagged-row", "retagged-delivery", "retagged-record",
    "credential-advance", "authority-rollback", "revoked", "rotation", "wrong-bytes"])
def test_newer_approval_refuses_inconsistent_historical_or_current_evidence(fixture, fault):
    fd, put, original = fixture
    args = newer_approval(original)
    auth, ledger = args["authorization"], args["owner_ledger"]
    if fault == "foreign-binding":
        auth["host_fingerprint"] = "f"*64
    elif fault == "foreign-credential":
        auth["credential_id"] = "foreign"
    elif fault == "foreign-auth":
        auth["authorization_id"] = str(uuid.uuid4())
        ledger["canonical"]["authorization_id"] = auth["authorization_id"]
    elif fault == "stale-ledger":
        ledger["canonical"]["authorization_revision"] = 1
    elif fault == "retagged-row":
        ledger["canonical"]["requests"][0]["authorization_revision"] = 2
    elif fault == "retagged-delivery":
        args["verified_delivery"] = dict(args["verified_delivery"], authorization_revision=2)
    elif fault == "retagged-record":
        record = dict(v._installed_record(args["selected"], auth, args["verified_delivery"]),
                      installed_at=1)
        put(".json", v._canonical(record))
    elif fault == "credential-advance":
        args["selected"] = dict(args["selected"], credential_revision=2)
        args["policy"]["credential_revision"] = 2
        auth["credential_revision"] = ledger["canonical"]["credential_revision"] = 2
    elif fault == "authority-rollback":
        args["policy"]["authority_revision"] = auth["revision"] = 0
        ledger["canonical"]["authorization_revision"] = 0
    elif fault == "revoked":
        auth["status"] = ledger["canonical"]["authorization_status"] = "revoked"
        ledger.update(phase="revoked", revoked=True)
    elif fault == "rotation":
        ledger["canonical"]["rotation_required"] = True
    else:
        put(".secret", b"wrong installed value")
    with pytest.raises(v.WitnessHold):
        v.attest_installed(fd, **args)


@pytest.mark.parametrize("case", ["restart", "revocation", "newer-approval"])
def test_selected_host_install_verifier_accepts_historical_observations(fixture, case):
    fd, put, original = fixture
    # Exact companion checkout is pinned in both source workflows.
    spec = importlib.util.spec_from_file_location("host_archive_ipc",
        ROOT/"companions/host-install/src/zog/host_install/archive_provider_protected_ipc.py")
    host = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(host)
    # Synthetic envelope projections model protected originals; this is not
    # proof of canonical authority signatures or native custody.
    evidence = host.capture_original_ack_evidence(policy=original["policy"],
        transfer=original["original_transfer"], verified_authorization=original["authorization"],
        verified_delivery=original["verified_delivery"],
        signed_authorization={"authorization":original["authorization"]},
        signed_delivery={"delivery":original["verified_delivery"]}, verified_at=1)
    args = newer_approval(original) if case != "restart" else {
        **original, "policy":dict(original["policy"]),
        "owner_ledger":copy.deepcopy(original["owner_ledger"])}
    args["policy"].update(boot_id=str(uuid.uuid4()), invocation_id=str(uuid.uuid4()))
    authority = args["authorization"]
    ledger = args["owner_ledger"]
    if case == "revocation":
        authority.update(status="revoked", revoked_at=2)
        ledger.update(phase="revoked", revoked=True)
        ledger["canonical"]["authorization_status"] = "revoked"
        put(".revoked.json", v._canonical(v._revoked_record(args["selected"], authority)))
        args.pop("authorization")
        args.pop("verified_delivery")
        ack = v.attest_revoked(fd, signed_revocation_verified=authority, **args)
    else:
        ack = v.attest_installed(fd, **args)
    key = args["signing_key"].public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert host.verify_native_signed_ack(ack, policy=args["policy"],
        transfer=args["original_transfer"], expected_kind=ack["kind"],
        fresh_nonce=args["nonce"], minimum_sequence=args["sequence"],
        attester_public_key=key, original_evidence=evidence,
        current_authorization=authority, owner_ledger=ledger) == {
            "status":"verified-"+ack["kind"]+"-observation-no-redelivery",
            "sequence":args["sequence"]}
