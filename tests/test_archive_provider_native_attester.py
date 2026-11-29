"""Source-only tests with synthetic bytes and ephemeral attester key."""
import base64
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
    auth = {"authorization_id": uid(), "revision": 1, "credential_revision": 1,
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
