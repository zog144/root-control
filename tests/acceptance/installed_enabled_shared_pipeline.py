"""Actual installed candidate Root/accepted Box client lifecycle, disposable hosted PID1 only.

Reuse the existing compiler byte fixture and static finite-job program.
No module-gate override, simulated daemon, test-selected transport identity
or replacement of the production fixed-path startup contract.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time

from zog.root_control import shared_compilation as s, shared_execution as e

spec = importlib.util.spec_from_file_location(
    "pid1_fixture", Path(__file__).resolve().parents[1] / "test_shared_execution_pid1.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
Fixture = fixture.fixture.Fixture

# Execute every client API in a fresh actual nonroot process, with the
# account's real home, no supplementary groups and the installed modules.
CLIENT = r"""
import json, os, sys
from pathlib import Path
from zog.box_control import shared_builds
from zog.box_control.api import BoxControl
from zog.box_control.project import Project
from zog.box_control.runtime.root_control import RootControlSystemdTransport
from zog.root_control import shared_compilation, shared_execution
assert os.geteuid() != 0 and not os.getgroups()
assert shared_builds.CLIENT_COMPLETE is True
assert shared_compilation.LIVE_ACTIVATION is False
assert shared_execution.CAPABILITY_COMPLETE is False
for module in (shared_builds, shared_compilation, shared_execution):
    assert Path(module.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
request=json.load(sys.stdin)
control=BoxControl(Project(Path(request['project'])),
    systemd_transport=RootControlSystemdTransport(Path(request['socket'])))
assert control.project.is_inside_home()
if request['method']=='capabilities':
    result=control.systemd_transport.shared_compilation(
        'capabilities',project_root=control.project.path)
elif request['method'] in ('producer_open','producer_abandon','abandoned_preflight'):
    from types import SimpleNamespace
    from zog.image_build.configuration import configured_runner
    from zog.image_build import cleanup, shared_compilation as producer
    from zog.image_build.engine import ImageBuild
    assert Path(cleanup.__file__).resolve().is_relative_to(Path(sys.prefix))
    runner=configured_runner(Path(request['kwargs']['config']),control.project.state_dir)
    builder=SimpleNamespace(state=control.project.state_dir,runner=runner)
    if request['method']=='abandoned_preflight':
        with ImageBuild.locked(builder):
            if request['kwargs'].get('interrupt'):
                # Inject only a local deletion failure, after real proof and
                # durable intent, then retry with the unmodified cleanup path.
                def cut(_path):raise OSError("fixture cut before local discard")
                cleanup.discard_staging=cut
            result=cleanup.abandoned_workspaces(builder,apply=True,locked=True)
    else:
        opening=request['kwargs']['opening']
        attempt=builder.state/'image-build/attempts'/opening['attempt_id']
        if request['method']=='producer_open':
            root=Path(opening['compiler_root'])
            selection=SimpleNamespace(root=root,generation=opening['compiler_generation'],
                manifest=json.loads((root.parent/'manifest.json').read_text()))
            builder._pipeline_record=dict(pipeline_id=opening['pipeline_id'],shared_open_plan=opening)
            builder.integrity_policy=opening['integrity_policy']
            with ImageBuild.locked(builder):
                producer.SharedCompilation(builder,attempt,selection,opening['package_order'])
            result=True
        else:
            with ImageBuild.locked(builder):producer.abandon(builder,attempt)
            result=json.loads((attempt/'shared-compilation/release.json').read_text())['receipt']
else:
    result=getattr(control,request['method'])(*request['args'],**request['kwargs'])
print(json.dumps(result,sort_keys=True))
"""


def own_tree(path, uid, gid):
    for p in (path, *path.rglob("*")):
        os.chown(p, uid, gid, follow_symlinks=False)


def main():
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert os.geteuid() == os.getegid() == 0
    assert Path("/proc/1/comm").read_text().strip() == "systemd"
    uid = int(os.environ["SUDO_UID"])
    account = pwd.getpwuid(uid)
    gid = account.pw_gid
    assert uid > 0 and gid > 0
    assert s.LIVE_ACTIVATION is e.CAPABILITY_COMPLETE is False
    assert Path(s.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    env = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C", LC_ALL="C",
               HOME=account.pw_dir)
    config = Path("/etc/zog/shared-execution.json")
    store = Path("/var/lib/zog/shared-build-resources")
    approvals = Path("/var/lib/zog/shared-build-approvals")
    journal = Path("/var/lib/zog/journal-barriers")
    broker = Path("/run/zog-journal-broker")
    helper = Path("/usr/libexec/zog/journal-wait")
    retired = approvals.with_name(approvals.name+"-retired")
    fixed = (config, store, approvals, retired, journal, broker, helper)
    assert all(not p.exists() and not p.is_symlink() for p in fixed)
    assert not Path("/run/zog/root-control.sock").exists()
    with tempfile.TemporaryDirectory(dir=account.pw_dir, prefix="zog-installed-shared-") as home, \
            tempfile.TemporaryDirectory(dir="/var/lib", prefix="zog-installed-control-") as runtime:
        base = Path(home)
        base.chmod(0o755)
        runtime = Path(runtime)
        runtime.chmod(0o755)
        socket = runtime / "control.sock"
        f = Fixture(base, "development")
        # Fixture's default protected store is not used for installed startup.
        f.store.rmdir()
        f.store = store
        f.path = store / hashlib.sha256(str(f.project).encode()).hexdigest() / f.rid
        f.root = f.path / "root"
        program = f.project / "fixture.c"
        program.write_text(fixture.PROGRAM)
        subprocess.run(["gcc", "-static", "-O2", str(program), "-o",
                        str(f.source / "usr/bin/fixture")], check=True, timeout=60)
        fixture.fixture.mount_placeholders(f)
        f.original = fixture.rows(f.source, True)
        f.manifest["outputs"] = f.original
        fixture.save(f.source.parent / "manifest.json", f.manifest)
        f.open["compiler_manifest_identity"] = s.digest(f.manifest)
        own_tree(f.project, uid, gid)

        def client(method, *args, check=True, **kwargs):
            command = [sys.executable, "-I", "-B", "-c", CLIENT]
            result = subprocess.run(command, user=uid, group=gid, extra_groups=[],
                env=env, cwd="/", input=json.dumps(dict(project=str(f.project),
                socket=str(socket), method=method, args=args, kwargs=kwargs)),
                capture_output=True, text=True, timeout=65)
            if not check:
                return result
            assert result.returncode == 0, (method, result.stderr, result.stdout)
            return json.loads(result.stdout)

        daemon = None
        units = []
        try:
            for p in (config.parent, helper.parent, store.parent):
                p.mkdir(parents=True, exist_ok=True)
            for p in (store, approvals):
                p.mkdir(mode=0o700)
            fixture.save(config, dict(schema="zog-shared-startup-v1", mode="enabled"))
            config.chmod(0o600)
            subprocess.run(["gcc", "-static", "-O2",
                str(Path(s.__file__).parent / "native/journal-wait.c"), "-o", str(helper)],
                check=True, timeout=60)
            helper.chmod(0o555)
            daemon = subprocess.Popen([sys.executable, "-I", "-B", "-m",
                "zog.root_control.daemon"], cwd="/", env=dict(env,
                    ROOT_CONTROL_SOCKET=str(socket), ROOT_CONTROL_SOCKET_GID=str(gid),
                    ROOT_CONTROL_JOURNAL_BARRIER="1"), stdin=subprocess.DEVNULL)
            deadline = time.monotonic() + 10
            while not socket.is_socket():
                assert daemon.poll() is None and time.monotonic() < deadline
                time.sleep(.05)
            refused = client("capabilities", check=False)
            assert refused.returncode != 0 and "no selected shared Project/peer grant" in refused.stderr
            assert not list(store.iterdir())
            print("INSTALLED_ENABLED_NO_GRANT_REFUSED", flush=True)

            # Independent root-side selection, not client-provided authority.
            grant = dict(schema="zog-shared-execution-selection-v1", project=str(f.project),
                peer=[uid,gid], selection=f.open, project_backing=e.backing_identity(f.project,(uid,gid)),
                state_backing=e.backing_identity(f.project/"state",(uid,gid)),
                generation_inode=s.inode(f.source.stat()))
            grant_path = approvals / (hashlib.sha256(str(f.project).encode()).hexdigest()+"-"+f.rid+".json")
            temp = grant_path.with_suffix(".pending")
            with open(temp, "xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(json.dumps(grant, sort_keys=True).encode())
                stream.flush(); os.fsync(stream.fileno())
            os.replace(temp, grant_path)
            fd=os.open(approvals,os.O_DIRECTORY); os.fsync(fd); os.close(fd)
            from zog.box_control.shared_protocol import CAPABILITIES
            assert client("capabilities") == CAPABILITIES

            def call(req):
                if req["operation"] == "workspace-open":
                    own_tree(f.project/"state/image-build/attempts", uid, gid)
                return client("shared_call", req, s.digest(req))
            f.call = call
            opened = call(f.open)
            assert call(f.open) == opened and opened["binding"]["uid"] == uid
            assert f.record()["io"]["completed_full_imports"] == 1
            for rel in ("image-build", "image-build/source", "image-build/output"):
                assert (f.root/rel).is_dir() and (f.root/rel).stat().st_mode & 0o777 == 0o555
                assert (f.root/rel).stat().st_ino != (f.source/rel).stat().st_ino
                assert rel not in f.record()["base"]
            assert not list((f.root/"image-build/source").iterdir())
            assert not list((f.root/"image-build/output").iterdir())
            print("INSTALLED_INITIAL_EMPTY_RESERVED_SCAFFOLDS_ACCEPTED", flush=True)
            original_inode = (f.root/"usr/bin/compiler").stat().st_ino
            previous = "-"
            for i, package in enumerate(f.open["package_order"]):
                p, work, inputs = f.workspace(package)
                (p/"output/usr/bin").mkdir(parents=True)
                own_tree(p/"output", uid, gid)
                key = s.digest(work); wid = key[:32]
                request_id = client("issue_shared_build_request_id", root_id=f.rid, workspace_request=key)
                command = dict(build_root_id=f.rid, source_workspace_id=wid+"-source",
                    output_workspace_id=wid+"-output", command=["/usr/bin/fixture",package,previous],
                    environment={"PATH":"/usr/bin"}, working_directory="/image-build/source",
                    startup_timeout_seconds=15, execution_timeout_seconds=20, termination_grace_seconds=3,
                    resource_limits={"thread-count-maximum":32,"memory-maximum-bytes":128*1024*1024},
                    read_only_root=True, network_access=False)
                job = client("submit_shared_build_job", request_id=request_id, root_id=f.rid,
                             workspace_request=key, **command)
                jid = job["job_id"]
                # Read unit identities from the authoritative retained job.
                saved_path = f.path/"jobs"/(jid+".json")
                saved = json.loads(saved_path.read_text())
                units.extend([saved["unit_name"],saved["slice_name"]])
                assert job["state"] == "running"
                fixture.write(p/"source/proceed","go")
                os.chown(p/"source/proceed",uid,gid)
                deadline = time.monotonic()+30
                while True:
                    job = client("refresh_shared_build_job",jid)
                    if job["process_cleanup_complete"]:
                        break
                    assert time.monotonic()<deadline, job
                    time.sleep(.1)
                assert job["outcome"]=="success", job
                released_job=client("release_shared_build_job",jid)
                assert released_job["resources_released"] is True
                saved=json.loads(saved_path.read_text())
                receipt=json.loads((journal/(saved["journal_barrier_token"]+".json")).read_text())
                assert receipt["status"]=="synchronized"
                assert receipt["invocation_id"]==job["invocation_id"]
                release=call(dict(operation="workspace-release",root_id=f.rid,package=package,workspace_request=key))
                result=dict(inputs=inputs,outputs=fixture.rows(p/"output",False))
                result["identity"]=s.digest(result)
                fixture.save(p/"result.json",result)
                os.chown(p/"result.json",uid,gid)
                replacement=({"policy":s.REPLACEMENT,"packages":{package:f.manifest["packages"][package]["identity"]}}
                            if package in f.manifest["packages"] else {})
                req=dict(operation="integrate",root_id=f.rid,package=package,index=i,prefix=work["prefix"],
                    output=str(p/"output"),result_identity=result["identity"],output_inventory=result["outputs"],
                    replacement=replacement,workspace_release=s.digest(release))
                integrated=call(req); assert call(req)==integrated
                assert (f.root/"usr/bin"/package).read_text()==package
                assert (f.root/"usr/bin/compiler").stat().st_ino==original_inode
                previous=package
                print("INSTALLED_ENABLED_JOB_INTEGRATED",package,"journal=synchronized",flush=True)
            info=client("shared_root_status",f.rid)
            assert info["import_io"]["completed_full_imports"]==1
            assert info["import_io"]["hash_bytes"]==0
            assert len(info["integrations"])==2
            assert call(dict(operation="release",root_id=f.rid,reason="complete",prefix=info["prefix"]))["state"]=="released"
            proof=client("shared_reclamation_status",f.rid)
            assert proof["cleanup_verified"] and proof["footprint_absent"] and not f.root.exists()
            assert all(j["resources_released"] for j in proof["jobs"]) and len(proof["jobs"])==2
            # Retire the original grant without altering its bytes. Actual selected
            # nonroot Box reclamation must still consume the same terminal proof.
            retired.mkdir(mode=0o700)
            original_grant=grant_path.read_bytes()
            original_record=(f.path/"record.json").read_bytes()
            grant_path.rename(retired/grant_path.name)
            assert client("shared_reclamation_status",f.rid)==proof
            assert client("shared_reclamation_status",f.rid)==proof
            assert (retired/grant_path.name).read_bytes()==original_grant
            assert (f.path/"record.json").read_bytes()==original_record
            assert client("capabilities",check=False).returncode!=0
            assert client("shared_call",f.open,s.digest(f.open),check=False).returncode!=0
            # Deliberately hide both job ledgers on the disposable fixture.
            # The retained integrations still require terminal job evidence.
            for n in ("jobs","shared-jobs"):(f.path/n).rename(f.path/(n+".hidden"))
            try:
                assert client("shared_reclamation_status",f.rid,check=False).returncode!=0
            finally:
                for n in ("jobs","shared-jobs"):(f.path/(n+".hidden")).rename(f.path/n)
            assert client("shared_reclamation_status",f.rid)==proof
            print("INSTALLED_RETIRED_GRANT_RECLAMATION_PASS",flush=True)
            # A second opening is abandoned before any Root import or job.
            # Construct the exact retained producer checkpoint shape, then
            # exercise the actual PR58 abandoned-workspace preflight.
            pipeline="c"*32; attempt="image-"+"d"*32
            rid=s.digest(dict(pipeline=pipeline,attempt=attempt,contract=s.CONTRACT))[:32]
            opening=dict(f.open,pipeline_id=pipeline,attempt_id=attempt,root_id=rid)
            grant2=dict(grant,selection=opening)
            live=approvals/e.SharedExecution._grant_name(f.project,rid)
            base=f.project/"state/image-build"
            attempt_path=base/"attempts"/attempt
            evidence=attempt_path/"shared-compilation"
            client_config=f.project/"controller-fixture.json"
            fixture.save(client_config,dict(project_root=str(f.project),socket_path=str(socket),
                startup_timeout_seconds=15,execution_timeout_seconds=20,termination_grace_seconds=3,
                wait_timeout_seconds=0,transport_timeout_seconds=30,
                resource_limits={"thread-count-maximum":32,"memory-maximum-bytes":128*1024*1024}))
            os.chown(client_config,uid,gid)
            fixture.save(live,grant2);live.chmod(0o600)
            # A disposable substituted compiler directory makes the actual
            # daemon refuse this opening before a root record is created.
            held=f.source.with_name("fixture-original-root")
            f.source.rename(held);f.source.mkdir();os.chown(f.source,uid,gid)
            try:
                rejected=client("producer_open",opening=opening,config=str(client_config),check=False)
            finally:
                f.source.rmdir();held.rename(f.source)
            assert rejected.returncode!=0 and (evidence/"open.json").is_file(),rejected.stderr
            assert "receipt" not in json.loads((evidence/"open.json").read_text())
            assert not (store/hashlib.sha256(str(f.project).encode()).hexdigest()/rid).exists()
            release=client("producer_abandon",opening=opening,config=str(client_config))
            assert release["state"]=="released",release
            live.rename(retired/live.name)
            fixture.save(attempt_path/"status.json",dict(status="released",pipeline_id=pipeline))
            fixture.write(attempt_path/"composed/disposable","partial")
            policy=dict(compilation_environment="shared",controller=dict(project_root=str(f.project),socket_path=str(socket)))
            fixture.save(base/"pipelines"/pipeline/"pipeline.json",dict(schema=1,pipeline_id=pipeline,
                attempts=dict(image=attempt),status="released",released=True,selection=str(f.source.parent),policy=policy))
            own_tree(base/"pipelines",uid,gid)
            own_tree(attempt_path,uid,gid)
            # A distinct fresh opening is independently selected before cleanup;
            # its grant may not authorize any previous opening or mutation.
            newer=dict(opening,pipeline_id="e"*32,attempt_id="image-"+"f"*32)
            newer["root_id"]=s.digest(dict(pipeline=newer["pipeline_id"],attempt=newer["attempt_id"],contract=s.CONTRACT))[:32]
            new_live=approvals/e.SharedExecution._grant_name(f.project,newer["root_id"])
            fixture.save(new_live,dict(grant,selection=newer));new_live.chmod(0o600)
            assert client("capabilities")==CAPABILITIES
            cut=client("abandoned_preflight",config=str(client_config),interrupt=True,check=False)
            assert cut.returncode!=0 and "fixture cut before local discard" in cut.stderr,cut.stderr
            assert json.loads((attempt_path/"abandoned-cleanup.json").read_text())["phase"]=="removing"
            report=client("abandoned_preflight",config=str(client_config))
            assert not report["blocked"] and str(attempt_path/"composed") in report["removed"],report
            assert client("abandoned_preflight",config=str(client_config))["removed"]==[]
            assert (evidence/"open.json").is_file() and (evidence/"release.json").is_file()
            print("INSTALLED_IMAGE_BUILD_ABANDONED_PREFLIGHT_PASS",flush=True)
            assert fixture.rows(f.source,True)==f.original
            print("INSTALLED_ENABLED_SHARED_PIPELINE_PASS",json.dumps(dict(peer=[uid,gid],jobs=2,
                  import_io=info["import_io"],integrations=info["integrations"],
                  systemd=subprocess.check_output(["systemctl","--version"],text=True).splitlines()[0]),
                  sort_keys=True),flush=True)
        finally:
            if daemon is not None:
                daemon.terminate()
                try: daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.kill(); daemon.wait(timeout=5)
            for unit in units:
                subprocess.run(["systemctl","stop",unit],check=False,timeout=15)
                subprocess.run(["systemctl","reset-failed",unit],check=False,timeout=15)
            anchors=approvals/"workspace-anchors"
            if anchors.exists():
                for target in sorted(anchors.rglob("*"),key=lambda p:len(p.parts),reverse=True):
                    if target.name in ("source","output") and e.SharedExecution._mount_row(target):
                        subprocess.run(["umount",str(target)],check=True,timeout=10)
            for p in fixed:
                if p.is_dir(): shutil.rmtree(p)
                else: p.unlink(missing_ok=True)


if __name__=="__main__":
    main()
