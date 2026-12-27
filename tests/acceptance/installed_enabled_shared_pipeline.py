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
elif request['method']=='protected_old_replay':
    opening=request['args'][0]
    result=control.systemd_transport.shared_compilation('call',project_root=control.project.path,
        request=opening,request_id=request['args'][1])
elif request['method'].startswith('producer_'):
    import hashlib, platform
    from unittest.mock import patch
    from zog.image_build.engine import ImageBuild, read_selection
    from zog.image_build.configuration import configured_runner
    from zog.image_build import cleanup, ImageBuildError
    from zog.image_build.shared_compilation import opening_binding
    from zog.image_build.metadata import load_packages, order
    assert Path(cleanup.__file__).resolve().is_relative_to(Path(sys.prefix))
    project=Path(request['project'])
    state=project/'state'
    recipes=project/'package'
    config=project/'reclamation-controller.json'
    method=request['method']
    args=request['args']
    if method=='producer_setup':
        recipes.mkdir()
        pins=dict(schema=1,date='2026-10-01',packages={})
        for name in ('alpha','beta'):
            directory=recipes/name; directory.mkdir()
            payload=name.encode()
            (directory/'payload.txt').write_bytes(payload)
            sources=[dict(url='recipe:payload.txt',sha256=hashlib.sha256(payload).hexdigest(),
                          destination='payload.txt',archive=False)]
            for leaf,value in {
                'sources.py':sources,
                'dependencies.py':dict(build=[],runtime=['alpha'] if name=='beta' else []),
                'build.py':dict(build=[['/usr/bin/reclaim-fixture',name,'build']],
                                install=[['/usr/bin/reclaim-fixture',name,'install']]),
                'produce-manifest.py':['usr/share/'+name],
            }.items(): (directory/leaf).write_text(repr(value))
            pins['packages'][name]={'sources':sources}
        (recipes/'commit-pin.py').write_text(repr(pins))
        config.write_text(json.dumps(dict(project_root=str(project),socket_path=request['socket'],
            startup_timeout_seconds=15,execution_timeout_seconds=20,termination_grace_seconds=3,
            wait_timeout_seconds=45,transport_timeout_seconds=45,
            resource_limits={'thread-count-maximum':32,'memory-maximum-bytes':128*1024*1024})))
        base=ImageBuild(package_dir=recipes,state_dir=state)
        result={}
        for name in ('good','bad'):
            selection=base._publish(project/('producer-'+name),
                dict(schema=2,kind='image',architecture=platform.machine(),fixture=name),'image',{})
            result[name]=str(selection.root.parent)
    else:
        b=ImageBuild(package_dir=recipes,state_dir=state,runner=configured_runner(config,state),
                     integrity_policy='development',compilation_environment='shared')
        if method=='producer_plan':
            directory,targets,pipeline,attempt=args
            sel=read_selection(directory,integrity_policy='development')
            result=dict(operation='open',**opening_binding(sel,'development',
                 order(load_packages(recipes),targets),pipeline,attempt))
        elif method=='producer_run':
            opening,targets=args
            sel=read_selection(Path(opening['compiler_root']).parent,integrity_policy='development')
            record=b.prepare_pipeline('image',sel,targets=targets,shared_open_plan=opening)
            assert record['pipeline_id']==opening['pipeline_id']
            error=None
            try: b.resume(record['pipeline_id'])
            except Exception as exc: error=str(exc)
            assert error is not None
            result=b.release_pipeline(record['pipeline_id'])
            assert result['status']=='released'
            result['failure']=error
        elif method=='producer_preflight':
            opening,targets,interruption=args
            sel=read_selection(Path(opening['compiler_root']).parent,integrity_policy='development')
            if interruption:
                original=cleanup.discard_staging
                def cut(path):
                    if path==Path(interruption):raise OSError('fixture interrupted existing discard')
                    return original(path)
                with patch.object(cleanup,'discard_staging',cut):
                    try:b.prepare_pipeline('image',sel,targets=targets,shared_open_plan=opening)
                    except ImageBuildError as exc:
                        assert 'fixture interrupted existing discard' in str(exc),str(exc)
                        result={'interrupted':True}
                    else: raise AssertionError('missing cleanup interruption')
            else:
                result=b.prepare_pipeline('image',sel,targets=targets,shared_open_plan=opening)
        elif method=='producer_repeat':
            result=cleanup.abandoned_workspaces(b,apply=True)
        else: raise AssertionError(method)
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
            # This independent hosted regression models ONLY the observed boot
            # epoch used in grant backing verification. All protected records,
            # actual daemon, socket peer, PID1, finite jobs and cleanup are real.
            # Kernel reboot is not performed; the production startup lane on
            # PR70 itself uses the unmodified actual kernel boot observation.
            observed_boot=runtime/"fixture-boot"
            original_boot=e.boot_id()
            observed_boot.write_text(original_boot)
            observed_boot.chmod(0o600)
            e.boot_id=lambda:observed_boot.read_text()
            boot_driver=(
                "import runpy,sys;from pathlib import Path;"
                "from zog.root_control import shared_execution as e;"
                "p=Path(sys.argv[1]);e.boot_id=lambda:p.read_text();"
                "sys.argv=['root-control'];runpy.run_module('zog.root_control.daemon',run_name='__main__')"
            )
            daemon = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                boot_driver,str(observed_boot)], cwd="/", env=dict(env,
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
            # Full real producer lifecycle: no hand-written pipeline or release checkpoint.
            code=f.project/"reclaim-fixture.c"
            code.write_text("""#include <stdio.h>
#include <sys/stat.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc != 3) return 99;
  if (!strcmp(argv[1],"beta")) {
    if (access("/usr/share/alpha",R_OK)) return 91;
    FILE *p=fopen("/image-build/output/partial","w"); if (!p) return 92;
    fputs("partial",p); fclose(p); return 7;
  }
  if (!strcmp(argv[2],"build")) return 0;
  mkdir("/image-build/output/usr",0755);
  mkdir("/image-build/output/usr/share",0755);
  FILE *p=fopen("/image-build/output/usr/share/alpha","w");
  if (!p) return 93;
  fputs("alpha",p); fclose(p); return 0;
}
""")
            good=f.project/"producer-good"
            (good/"usr/bin").mkdir(parents=True)
            subprocess.run(["gcc","-static","-O2",str(code),"-o",str(good/"usr/bin/reclaim-fixture")],
                           check=True,timeout=60)
            bad=f.project/"producer-bad"
            shutil.copytree(good,bad)
            (bad/"image-build/foreign").mkdir(parents=True)
            own_tree(good,uid,gid);own_tree(bad,uid,gid)
            dirs=client("producer_setup")
            def authorize_fixture(opening):
                path=approvals/e.SharedExecution._grant_name(f.project,opening["root_id"])
                source=Path(opening["compiler_root"])
                g=dict(schema="zog-shared-execution-selection-v1",project=str(f.project),
                    peer=[uid,gid],selection=opening,project_backing=e.backing_identity(f.project,(uid,gid)),
                    state_backing=e.backing_identity(f.project/"state",(uid,gid)),
                    generation_inode=s.inode(source.stat()))
                fixture.save(path,g);path.chmod(0o600)
                return path
            base=f.project/"state/image-build"
            old=[]
            for label,targets,pipeline,attempt in (
                ("bad",["alpha"],"c"*32,"image-"+"d"*32),
                ("good",["beta"],"e"*32,"image-"+"f"*32)):
                selection=client("producer_plan",dirs[label],targets,pipeline,attempt)
                live=authorize_fixture(selection)
                outcome=client("producer_run",selection,targets)
                assert outcome["attempts"]["image"]==attempt
                rid=selection["root_id"]
                path=store/hashlib.sha256(str(f.project).encode()).hexdigest()/rid
                attempt_path=base/"attempts"/attempt
                proof=client("shared_reclamation_status",rid)
                record=(path/"record.json").read_bytes()
                open_checkpoint=json.loads((attempt_path/"shared-compilation/open.json").read_text())
                assert proof["cleanup_verified"] and proof["footprint_absent"]
                if label=="bad":
                    assert "receipt" not in open_checkpoint and not proof["jobs"] and not proof["prefix"]
                else:
                    assert "status 7" in outcome["failure"],outcome
                    assert "receipt" in open_checkpoint and len(proof["prefix"])==1 and len(proof["jobs"])==3
                    assert (attempt_path/"packages/alpha/result.json").is_file()
                    assert (attempt_path/"packages/beta/output/partial").read_text()=="partial"
                original=live.read_bytes();live.rename(retired/live.name)
                old.append((selection,path,attempt_path,retired/live.name,original,record))
            # Model post-reboot observation while preserving old grant bytes.
            # Publish a current-epoch opening only after prior roots released.
            observed_boot.write_text("f"*32 if original_boot!="f"*32 else "e"*32)
            assert e.boot_id()!=original_boot
            assert all(json.loads(x[4])["project_backing"]["boot_id"]==original_boot for x in old)
            # New independently selected root, distinct from both historical roots.
            selection=client("producer_plan",dirs["good"],["alpha"],"1"*32,"image-"+"2"*32)
            fresh=authorize_fixture(selection)
            assert json.loads(fresh.read_bytes())["project_backing"]["boot_id"]==e.boot_id()
            assert client("capabilities")==CAPABILITIES
            assert all(not (approvals/x[3].name).exists() for x in old)
            interrupted=old[1][2]/"packages/beta/source"
            assert client("producer_preflight",selection,["alpha"],str(interrupted))=={"interrupted":True}
            assert json.loads((old[1][2]/"abandoned-cleanup.json").read_text())["phase"]=="removing"
            assert not (base/"pipelines"/selection["pipeline_id"]).exists()
            done=client("producer_preflight",selection,["alpha"],None)
            assert done["status"]=="prepared"
            assert client("producer_repeat")["removed"]==[]
            for opening,path,attempt_path,archived,grant_bytes,record in old:
                assert archived.read_bytes()==grant_bytes and (path/"record.json").read_bytes()==record
                assert json.loads((attempt_path/"abandoned-cleanup.json").read_text())["phase"]=="complete"
                assert client("shared_reclamation_status",opening["root_id"])["cleanup_verified"]
                # A prior accepted local open may return its exact cached receipt
                # when a different current grant enables capability. It may not
                # authorize a new RPC; test the actual privileged boundary.
                assert client("protected_old_replay",opening,s.digest(opening),check=False).returncode!=0
                assert not (path/"root").exists() and (path/"record.json").read_bytes()==record
            assert not interrupted.exists()
            assert not (old[1][2]/"packages/beta/output").exists()
            assert (old[1][2]/"packages/alpha/result.json").is_file()
            assert (old[1][2]/"packages/alpha/output/usr/share/alpha").read_text()=="alpha"
            fresh.unlink()
            print("INSTALLED_IMAGE_BUILD_MODELED_REBOOT_REAL_ABANDONED_PREFLIGHT_PASS",flush=True)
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
