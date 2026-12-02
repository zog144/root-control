"""Source-only tests: no real mount, credential, or native operation."""
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "receiver_runtime_launcher",
    Path(__file__).resolve().parents[1] / "tools/launch_issuer_receiver_runtime.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)

HASH = "a"*64
TABLE = "0 8192 verity 1 7:1 7:2 4096 4096 1024 0 sha256 " + HASH + " -\n"
STATUS = "0 8192 verity V\n"


def selected():
    return dict(schema=v.SCHEMA, operation="runtime-check",
                manifest_sha256=HASH, verifier_sha256=HASH, verity_root_hash=HASH,
                verity_table_sha256=v.digest(TABLE.encode()),
                python_soabi="cpython-312-x86_64-linux-gnu")


def test_exact_approval_and_no_production_operation():
    assert v.approval(v.canonical(selected())) == selected()
    assert v.PRODUCTION_ACTIVATION is False
    for op in ("receive", "cancel", "recover", "shell", "arbitrary"):
        with pytest.raises(v.Hold, match="operation"):
            v.approval(v.canonical(dict(selected(), operation=op)))
    for extra in ("argv", "environment", "module", "admission"):
        with pytest.raises(v.Hold):
            v.approval(v.canonical(dict(selected(), **{extra: {}})))
    with pytest.raises(v.Hold):
        v.approval(v.canonical(dict(selected(), python_soabi="other")))
    with pytest.raises(v.Hold):
        v.approval(v.canonical(selected()) + b"\n")
    with pytest.raises(v.Hold):
        v.approval(b'{"operation":"runtime-check","operation":"receive"}')


def test_strict_verity_table():
    v.verity_table(TABLE, STATUS, selected())
    with pytest.raises(v.Hold):
        v.verity_table(TABLE, "0 8192 verity C\n", selected())
    for table in (TABLE.replace(HASH, "b"*64), TABLE.replace("sha256", "sha512"),
                  TABLE.rstrip() + " 1 ignore_corruption\n",
                  TABLE.rstrip() + " 1 restart_on_corruption\n",
                  TABLE + TABLE, TABLE.replace("verity 1", "linear 1")):
        with pytest.raises(v.Hold):
            v.verity_table(table, STATUS, dict(selected(), verity_table_sha256=v.digest(table.encode())))
    with pytest.raises(v.Hold):
        v.verity_table(TABLE + "\n", STATUS, selected())


MOUNT = "51 1 253:7 / /run/zog/receiver-runtime/capsule ro,nosuid,nodev - ext4 /dev/dm-7 ro\n"


def test_private_exact_readonly_mount():
    assert v.selected_mount(v.mountinfo(MOUNT), v.CAPSULE, 51)["device"] == "253:7"


@pytest.mark.parametrize("raw", [
    MOUNT.replace("ro,nosuid", "rw,nosuid"),
    MOUNT.replace("/dev/dm-7 ro", "/dev/dm-7 rw"),
    MOUNT.replace(" - ext4", " shared:4 - ext4"),
    MOUNT.replace("253:7 / /run", "253:7 /subdir /run"),
    MOUNT + "52 51 253:7 / /run/zog/receiver-runtime/capsule/rootfs/usr ro - ext4 /dev/dm-7 ro\n",
    MOUNT + "53 1 253:7 / /elsewhere rw - ext4 /dev/dm-7 ro\n",
    MOUNT + MOUNT.replace("51 1", "54 1"),
    MOUNT.replace("ext4", "tmpfs"),
])
def test_reject_mount_substitution_alias_or_mutability(raw):
    with pytest.raises(v.Hold):
        v.selected_mount(v.mountinfo(raw), v.CAPSULE, 51)


ELF = """Class: ELF64
Data: 2's complement, little endian
Machine: Advanced Micro Devices X86-64
[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]
"""


def test_dynamic_elf_requires_internal_basename_dependencies():
    assert v.elf_dependencies(ELF) == ("/lib64/ld-linux-x86-64.so.2", ["libc.so.6"])
    for extra in ("(RPATH) Library rpath: [/tmp]", "(RUNPATH) [$ORIGIN]",
                  "(AUDIT) [audit.so]", "(DEPAUDIT) [audit.so]",
                  "(FILTER) [external.so]", "(NEEDED) malformed"):
        with pytest.raises(v.Hold):
            v.elf_dependencies(ELF + extra)
    with pytest.raises(v.Hold):
        v.elf_dependencies(ELF.replace("libc.so.6", "/outside/libc.so.6"))
    with pytest.raises(v.Hold):
        v.elf_dependencies(ELF.replace("X86-64", "AArch64"))


def test_elf_closure_rejects_missing_or_ambiguous_dependency(tmp_path, monkeypatch):
    monkeypatch.setattr(v, "CAPSULE", tmp_path)
    files = {}
    def put(name):
        path = tmp_path / "rootfs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\x7fELFfixture")
        files["rootfs/" + name] = {"kind": "file"}
    put("usr/bin/python3.12")
    put("lib64/ld-linux-x86-64.so.2")
    monkeypatch.setattr(v, "command", lambda argv: ELF if argv[-1].endswith("python3.12")
                        else ELF.split("[Requesting")[0])
    manifest = lambda: v.canonical({"files": files})
    with pytest.raises(v.Hold, match="dependency absent"):
        v.inspect_elf(manifest())
    put("lib64/libc.so.6")
    assert v.inspect_elf(manifest()) == 3
    put("usr/lib64/libc.so.6")
    with pytest.raises(v.Hold, match="ambiguous"):
        v.inspect_elf(manifest())


def test_wrong_verifier_cannot_execute_even_if_approval_rehashed():
    raw = b"raise AssertionError('untrusted verifier executed')"
    with pytest.raises(v.Hold, match="verifier source differs"):
        v.verifier(raw, dict(selected(), verifier_sha256=hashlib.sha256(raw).hexdigest()), b"")


def test_main_orders_custody_checks_before_exec(tmp_path, monkeypatch):
    # Mock native operations only to verify call ordering, not to attest custody.
    import os
    from types import SimpleNamespace
    (tmp_path / "rootfs").mkdir()
    events = []
    monkeypatch.setattr(v, "CAPSULE", tmp_path)
    for name in ("getuid", "geteuid", "getgid", "getegid"):
        monkeypatch.setattr(os, name, lambda: 0)
    monkeypatch.setattr(v, "sys", SimpleNamespace(argv=["launcher"],
        flags=SimpleNamespace(isolated=True, no_site=True, dont_write_bytecode=True)))
    selected_approval = dict(selected(), verifier_sha256=v.VERIFIER_SHA256,
                             manifest_sha256=v.digest(b"fixture"))
    monkeypatch.setattr(v, "read_protected", lambda path, *a, **k:
        v.canonical(selected_approval) if path == v.APPROVAL else b"fixture")
    monkeypatch.setattr(v, "private_namespaces", lambda: events.append("private"))
    monkeypatch.setattr(v, "open_dir", lambda p: os.open(p, os.O_RDONLY | os.O_DIRECTORY))
    monkeypatch.setattr(v, "mount_identity", lambda *a: events.append("mount") or (1, 2, 3))
    monkeypatch.setattr(v, "verifier", lambda *a: events.append("verify") or {"manifest_sha256": selected_approval["manifest_sha256"]})
    monkeypatch.setattr(v, "inspect_elf", lambda *a: events.append("elf"))
    monkeypatch.setattr(v, "restrict_and_exec", lambda fd: events.append("exec"))
    v.main()
    assert events == ["private", "mount", "verify", "elf", "mount", "mount", "exec"]
    events.clear()
    calls = iter([(1,2,3), (4,2,3)])
    monkeypatch.setattr(v, "mount_identity", lambda *a: next(calls))
    with pytest.raises(v.Hold, match="mount changed"):
        v.main()
    assert "exec" not in events


@pytest.mark.parametrize("schema", [v.CAPSULE_SCHEMA, v.CAPSULE_V2])
def test_closed_report_matches_exact_manifest_and_counts(schema):
    files = {"rootfs/usr/bin/python3.12": {"kind":"file","sha256":HASH},
             "rootfs/opt/zog/receiver-site/package.py": {"kind":"file","sha256":HASH}}
    manifest = dict(schema=schema, files=files, wheels=[{}])
    report = dict(schema=schema, inventory_sha256=v.digest(v.canonical(files)),
        interpreter_sha256=HASH, wheel_count=1, installed_member_count=1,
        launch_python_flags=["-I","-S","-B"], allowed_import_paths=v.PATHS,
        target_interpreter_executed=False, receiver_imported=False,
        native_immutable_mount_verified=False, production_activation_authorized=False)
    if schema == v.CAPSULE_V2:
        manifest["relocation_receipt_sha256"]=v.RELOCATION_RECEIPT
        report.update(relocation_policy=v.RELOCATION_POLICY,
            relocation_receipt_sha256=v.RELOCATION_RECEIPT, noninstalled_member_count=1)
    raw=v.canonical(manifest)
    approved=dict(selected(),manifest_sha256=v.digest(raw))
    report["manifest_sha256"]=v.digest(raw)
    v.validate_report(report,raw,approved)
    for change in ({"schema":"unknown"}, {"inventory_sha256":"f"*64},
                   {"interpreter_sha256":"f"*64}, {"wheel_count":True},
                   {"installed_member_count":2}, {"production_activation_authorized":True},
                   {"unknown":False}, {"manifest_sha256":"f"*64}):
        with pytest.raises(v.Hold):
            v.validate_report(dict(report,**change),raw,approved)
    if schema == v.CAPSULE_V2:
        for change in ({"relocation_policy":"unknown"},
                       {"relocation_receipt_sha256":"f"*64},
                       {"noninstalled_member_count":True},
                       {"noninstalled_member_count":2}, {"schema":v.CAPSULE_SCHEMA}):
            with pytest.raises(v.Hold):
                v.validate_report(dict(report,**change),raw,approved)
        with pytest.raises(v.Hold):
            v.validate_report({k:x for k,x in report.items() if k!="relocation_policy"},raw,approved)
    else:
        with pytest.raises(v.Hold):
            v.validate_report(dict(report,noninstalled_member_count=1),raw,approved)


def test_explicit_verifier_selection_and_successor_report():
    assert v.verifier_selection(dict(verifier_sha256=v.VERIFIER_SHA256)) == (
        v.VERIFIER, v.VERIFIER_BLOB, False)
    assert v.verifier_selection(dict(verifier_sha256=v.SUCCESSOR_VERIFIER_SHA256)) == (
        v.SUCCESSOR_VERIFIER, v.SUCCESSOR_VERIFIER_BLOB, True)
    with pytest.raises(v.Hold, match="verifier source differs"):
        v.verifier_selection(dict(verifier_sha256=HASH))
    manifest = v.canonical(dict(schema=v.CAPSULE_V2,
        source_revisions={"root-control":v.SUCCESSOR_SOURCE}))
    report = dict(schema=v.CAPSULE_V2,wheel_count=25,installed_member_count=2907,
                  noninstalled_member_count=1)
    v.validate_successor_report(report,manifest)
    for change in ({"schema":v.CAPSULE_SCHEMA},{"wheel_count":24},
                   {"installed_member_count":2908},{"noninstalled_member_count":0}):
        with pytest.raises(v.Hold):
            v.validate_successor_report(dict(report,**change),manifest)
    with pytest.raises(v.Hold):
        v.validate_successor_report(report,v.canonical(dict(schema=v.CAPSULE_V2,
            source_revisions={"root-control":"7cea07336aacee09449597ac208ba5207ed2e51f"})))


@pytest.mark.parametrize("sentinel", [v.SUCCESSOR_SENTINEL,v.SUCCESSOR_TRAP])
def test_successor_diagnostic_cannot_enter_native_runtime(sentinel):
    manifest=v.canonical(dict(files={"rootfs/usr/bin/python3.12":{"sha256":sentinel}}))
    with pytest.raises(v.Hold,match="diagnostic successor runtime"):
        v.reject_successor_diagnostic(manifest)
    v.reject_successor_diagnostic(v.canonical(dict(files={"rootfs/usr/bin/python3.12":
                                                           {"sha256":HASH}})))
