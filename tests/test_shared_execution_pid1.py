"""Actual PID1/Unix-socket shared finite-job acceptance, disposable only."""
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time

import pytest
from zog.root_control import shared_execution as e
from zog.root_control import shared_compilation as s
from zog.root_control.build import BuildBackend
from zog.root_control.daemon import RootControlDaemon
from zog.root_control.protocol import encode,decode
from zog.root_control.systemd import BusctlSystemdBackend,SystemdBackendError
# pytest uses importlib mode; import the exact sibling fixture without
# modifying the production module search path.
import importlib.util
spec=importlib.util.spec_from_file_location("shared_storage_fixture",Path(__file__).with_name("test_shared_compilation.py"))
fixture=importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
make,rows,save,write=fixture.make,fixture.rows,fixture.save,fixture.write

pytestmark=pytest.mark.skipif(os.environ.get("ZOG_SHARED_PID1")!="1" or os.geteuid()!=0,
                             reason="explicit disposable actual PID1 lane")

PROGRAM=r"""
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
int main(int argc, char **argv) {
    if(argc!=3) return 20;
    int f=open("/usr/bin/compiler",O_WRONLY);
    if(f>=0){close(f);return 21;}
    if(strcmp(argv[2],"-")) {
        char previous[512];
        snprintf(previous,sizeof(previous),"/usr/bin/%s",argv[2]);
        f=open(previous,O_RDONLY); if(f<0)return 22; close(f);
    }
    char dest[512];
    snprintf(dest,sizeof(dest),"/image-build/output/usr/bin/%s",argv[1]);
    f=open(dest,O_CREAT|O_EXCL|O_WRONLY,0644);
    if(f<0)return 23;
    if(write(f,argv[1],strlen(argv[1]))!=(ssize_t)strlen(argv[1]))return 24;
    if(fsync(f)||close(f))return 25;
    for(int i=0;i<200;i++){if(access("/image-build/source/proceed",F_OK)==0)return 0;usleep(100000);}
    return 26;
}
"""

@pytest.mark.parametrize("count,uid,cut,cancel,via_box,recovery",[(2,0,True,False,False,None),(8,0,False,False,False,None),(2,65534,False,False,False,None),(2,0,False,True,False,None),(2,0,False,False,True,None),(2,0,False,False,True,"unprepared"),(2,0,False,False,True,"unpublished")])
def test_actual_shared_pipeline(make,count,uid,cut,cancel,via_box,recovery,monkeypatch):
    f=make()
    if uid:
        f.store.parent.chmod(0o755)
    f.open["package_order"]=["alpha","beta"]+[f"pkg{i}" for i in range(3,count+1)]
    c=f.project/"fixture.c";c.write_text(PROGRAM)
    subprocess.run(["gcc","-static","-O2",str(c),"-o",str(f.source/"usr/bin/fixture")],check=True)
    f.original=rows(f.source,True)
    f.manifest["outputs"]=f.original
    save(f.source.parent/"manifest.json",f.manifest)
    f.open["compiler_manifest_identity"]=s.digest(f.manifest)
    approvals=f.store.parent/"approvals";approvals.mkdir(mode=0o700)
    grant=dict(schema="zog-shared-execution-selection-v1",project=str(f.project),peer=[uid,uid],
               selection=f.open,project_backing=e.backing_identity(f.project,(uid,uid)),
               state_backing=e.backing_identity(f.project/"state",(uid,uid)),
               generation_inode=s.inode(f.source.stat()))
    p=approvals/(hashlib.sha256(str(f.project).encode()).hexdigest()+"-"+f.rid+".json")
    save(p,grant);p.chmod(0o600)
    socketpath=f.store.parent/"control.sock"
    # Nonroot case exercises actual production configured startup and the
    # real static stop hook / authenticated journal broker, not a stub.
    config=f.store.parent/"shared-execution.json"
    if uid:
        save(config,dict(schema="zog-shared-startup-v1",mode="enabled"));config.chmod(0o600)
        helper=f.store.parent/"journal-wait"
        subprocess.run(["gcc","-static","-O2",str(Path(s.__file__).parent/"native/journal-wait.c"),"-o",str(helper)],check=True)
    def start_daemon(interrupt=False):
        socketpath.unlink(missing_ok=True)
        pid=os.fork()
        if pid==0:
            try:
                if interrupt:
                    real_replace=os.replace
                    def replace(src,dst,*args,**kwargs):
                        result=real_replace(src,dst,*args,**kwargs)
                        if Path(dst)==f.root/"usr/bin/alpha":os._exit(73)
                        return result
                    os.replace=replace
                if via_box:
                    # Test-only exact tuple; never enable either production gate.
                    assert e.CAPABILITY_COMPLETE is False
                    e.CAPABILITY_COMPLETE=True
                systemd=BusctlSystemdBackend()
                if uid:
                    from zog.root_control.journal_barrier import JournalBarrier
                    from zog.root_control.shared_startup import configured_daemon
                    barrier=JournalBarrier(directory=f.store.parent/"journal-records",
                        socket_path=f.store.parent/"journal-broker/socket",helper=helper)
                    barrier.start()
                    with configured_daemon(socketpath,journal_barrier=barrier,socket_group_gid=uid,
                            config=config,store=f.store,approvals=approvals,systemd_backend=systemd,
                            ordinary_directory=f.store.parent/"ordinary") as daemon:
                        daemon.serve()
                    os._exit(72)
                ordinary=BuildBackend(systemd,directory=f.store.parent/"ordinary")
                shared=e.SharedExecution(systemd,f.store,approvals,ordinary)
                daemon=RootControlDaemon(socketpath,systemd_backend=systemd,shared_execution=shared,
                                         socket_group_gid=uid or None)
                daemon.serve()
            except BaseException:
                import traceback;traceback.print_exc()
                os._exit(71)
        deadline=time.monotonic()+10
        while not socketpath.exists():
            assert time.monotonic()<deadline
            time.sleep(.05)
        return pid
    pid=start_daemon(interrupt=cut)
    control=None
    if via_box:
        from zog.box_control import shared_builds
        from zog.box_control.api import BoxControl
        from zog.box_control.project import Project
        from zog.box_control.runtime.root_control import RootControlSystemdTransport
        assert shared_builds.CLIENT_COMPLETE is False
        monkeypatch.setattr(shared_builds,"CLIENT_COMPLETE",True)
        control=BoxControl(Project(f.project),systemd_transport=RootControlSystemdTransport(socketpath))
    units=[]
    def rpc(op,*,shared=True,**kw):
        req=dict(operation=op,project_root=str(f.project),**kw)
        if shared:req["shared_contract"]=s.CONTRACT
        def exchange():
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(60);conn.connect(str(socketpath));conn.sendall(encode(req))
                return decode(conn,deadline=time.monotonic()+60)
        if uid:
            r,w=os.pipe();child=os.fork()
            if child==0:
                os.close(r)
                try:
                    os.setgroups([]);os.setgid(uid);os.setuid(uid)
                    result=exchange()
                    with os.fdopen(w,"w") as stream:json.dump(result,stream)
                    os._exit(0)
                except BaseException:
                    os._exit(77)
            os.close(w)
            with os.fdopen(r) as stream:raw=stream.read()
            assert os.waitstatus_to_exitcode(os.waitpid(child,0)[1])==0
            result=json.loads(raw)
        else:result=exchange()
        if not result["ok"]:raise SystemdBackendError(result["error"])
        return result.get("result")
    def call(req,peer=(0,0)):
        assert peer==(0,0)
        if uid and req["operation"]=="workspace-open":
            for label in ("source","output"):os.chown(req[label],uid,uid)
        if via_box:return control.shared_call(req,s.digest(req))
        return rpc("shared_compilation_call",request=req,request_id=s.digest(req))
    f.call=call
    try:
        deadline=time.monotonic()+10
        while not socketpath.exists():
            assert time.monotonic()<deadline
            time.sleep(.05)
        if via_box or uid:
            from zog.box_control.shared_protocol import CAPABILITIES
            assert rpc("shared_compilation_capabilities")==CAPABILITIES
        else:
            with pytest.raises(SystemdBackendError,match="capability not yet accepted"):
                rpc("shared_compilation_capabilities")
        if recovery=="unpublished":
            absent=control.shared_root_status(f.rid)
            assert absent["state"]=="absent" and not absent["cleanup_verified"]
            receipt=control.shared_abandon_open(f.open,s.digest(f.open))
            assert receipt["state"]=="released"
            assert control.shared_abandon_open(f.open,s.digest(f.open))==receipt
            proof=control.shared_reclamation_status(f.rid)
            assert proof["cleanup_verified"] and proof["footprint_absent"] and proof["import_io"] is None
            assert not f.root.exists() and f.record()["binding"]==f.open
            assert rows(f.source,True)==f.original
            print("ZOG_SHARED_BOX_ABANDON_UNPUBLISHED_PASS")
            return
        opened=call(f.open);assert call(f.open)==opened
        assert f.record()["io"]["completed_full_imports"]==1
        original_inode=(f.root/"usr/bin/compiler").stat().st_ino
        with pytest.raises(SystemdBackendError,match="owns privileged mutation admission"):
            rpc("systemd_start_slice",shared=False,slice_name="zog-project-forbidden.slice",
                description="must not start")
        previous="-"
        for i,package in enumerate(f.open["package_order"]):
            p,work,inputs=f.workspace(package)
            (p/"output/usr/bin").mkdir(parents=True)
            if uid:
                os.chown(p/"output/usr",uid,uid)
                os.chown(p/"output/usr/bin",uid,uid)
            wkey=s.digest(work);wid=wkey[:32]
            request_id=(control.issue_shared_build_request_id(root_id=f.rid,workspace_request=wkey)
                        if via_box else f"r1-123-{i+1:032x}-"+"a"*64)
            jid=hashlib.sha256(request_id.encode()).hexdigest()[:32]
            common=dict(root_id=f.rid,workspace_id=wid,workspace_request=wkey,job_id=jid,request_id=request_id)
            command=dict(build_root_id=f.rid,source_workspace_id=wid+"-source",
                output_workspace_id=wid+"-output",command=["/usr/bin/fixture",package,previous],
                environment={"PATH":"/usr/bin"},working_directory="/image-build/source",
                startup_timeout_seconds=15,execution_timeout_seconds=20,
                termination_grace_seconds=3,resource_limits={"thread-count-maximum":32,
                "memory-maximum-bytes":128*1024*1024},read_only_root=True,network_access=False)
            if recovery=="unprepared":
                retired=control.cancel_shared_build_request(request_id=request_id,root_id=f.rid,
                    workspace_request=wkey,**command)
                assert retired["outcome"]=="cancelled" and retired["process_cleanup_complete"]
                assert retired["preparation_absent"] is True
                assert not (f.path/"jobs"/(jid+".json")).exists()
                assert control.release_shared_build_job(jid)["resources_released"]
                call(dict(operation="workspace-release",root_id=f.rid,package=package,workspace_request=wkey))
                assert call(dict(operation="release",root_id=f.rid,reason="abandoned"))["state"]=="released"
                proof=control.shared_reclamation_status(f.rid)
                assert proof["cleanup_verified"] and proof["footprint_absent"]
                assert control.refresh_shared_build_job(jid)["outcome"]=="cancelled"
                assert not f.root.exists() and rows(f.source,True)==f.original
                print("ZOG_SHARED_BOX_CANCEL_UNPREPARED_PASS")
                return
            if via_box:
                prepared=control.submit_shared_build_job(request_id=request_id,root_id=f.rid,workspace_request=wkey,**command)
                assert prepared["request"]==command and prepared["state"]=="running"
            else:
                prepared=rpc("shared_build_prepare",**common,request=command)
                assert prepared["request"]==command
                rpc("shared_build_start",**common,request=command)
            units.extend([prepared["unit_name"],prepared["slice_name"]])
            with pytest.raises(SystemdBackendError,match="start already attempted"):
                rpc("shared_build_start",**common,request=command)
            release=dict(operation="workspace-release",root_id=f.rid,package=package,workspace_request=wkey)
            with pytest.raises(SystemdBackendError,match="cleanup unproven|mount in protected shared storage"):
                rpc("shared_compilation_call",request=release,request_id=s.digest(release))
            live=rpc("shared_build_observe",**common)
            assert live.get('child_identity',{}).get('euid')==uid
            assert live.get('child_identity',{}).get('egid')==uid
            if cancel:
                with pytest.raises(SystemdBackendError,match="cancel invocation differs"):
                    rpc("shared_build_cancel",**common,expected_invocation_id="f"*32)
                rpc("shared_build_cancel",**common,expected_invocation_id=live["invocation_id"])
            else:write(p/'source/proceed','go')
            deadline=time.monotonic()+30
            while True:
                try:observed=rpc("shared_build_observe",**common)
                except SystemdBackendError as exc:
                    if str(exc) not in ('live build child PID/cgroup unavailable','live shared child mount readback disappeared'):raise
                    assert time.monotonic()<deadline
                    time.sleep(.1);continue
                if observed.get("shared_terminal"):break
                assert time.monotonic()<deadline,observed
                time.sleep(.1)
            assert observed["shared_terminal"]["success"] is (not cancel)
            if uid:assert observed["shared_terminal"]["journal_status"]=="synchronized"
            assert observed["properties"]
            assert observed["cgroup_io"]["job_id"]==jid and observed["cgroup_io"]["invocation_id"]==observed["invocation_id"]
            assert dict(observed["properties"])["RootDirectory"]==str(f.root)
            if via_box:
                local=control.refresh_shared_build_job(jid)
                assert local["outcome"]=="success" and local["process_cleanup_complete"] is True
                assert local["cgroup_io"]["job_id"]==jid
                control.release_shared_build_job(jid)
            else:assert rpc("shared_build_cleanup",**common) is True
            assert rpc("shared_build_cleanup",**common) is True
            terminal=rpc("shared_build_observe",**common)
            assert terminal["terminal"]["success"] is (not cancel) and "io" in terminal
            assert terminal["last_live_io"] is not None
            if uid:
                assert terminal["terminal"]["journal_status"]=="synchronized"
                saved=json.loads((f.path/"jobs"/(jid+".json")).read_text())
                receipt=json.loads((f.store.parent/"journal-records"/(saved["journal_barrier_token"]+".json")).read_text())
                assert receipt["status"]=="synchronized" and receipt["invocation_id"]==terminal["terminal"]["invocation_id"]
                print("ZOG_SHARED_CONFIGURED_BROKER_PASS",jid,receipt["status"])
            assert terminal["final_slice_io"]["available"] is True
            assert terminal["final_slice_io"]["cgroup"].endswith(prepared["slice_name"])
            assert terminal["final_slice_io"]["devices"] is not None
            released=call(release)
            result=dict(inputs=inputs,outputs=rows(p/"output",False));result["identity"]=s.digest(result)
            save(p/"result.json",result)
            replacement=({"policy":s.REPLACEMENT,"packages":{package:f.manifest["packages"][package]["identity"]}}
                         if package in f.manifest["packages"] else {})
            req=dict(operation="integrate",root_id=f.rid,package=package,index=i,prefix=work["prefix"],
                output=str(p/"output"),result_identity=result["identity"],output_inventory=result["outputs"],
                replacement=replacement,workspace_release=s.digest(released))
            if cancel:
                with pytest.raises(SystemdBackendError,match="successful terminal job evidence absent"):call(req)
                assert call(dict(operation="release",root_id=f.rid,reason="abandoned"))["state"]=="released"
                assert rpc("shared_compilation_root_status",root_id=f.rid)["footprint_absent"] is True
                print("ZOG_SHARED_CANCEL_PASS",json.dumps(dict(uid=uid,io=terminal["io"],last_live_io=terminal["last_live_io"],final_slice_io=terminal["final_slice_io"])))
                return
            if cut and i==0:
                with pytest.raises((ConnectionError,OSError)):call(req)
                assert os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])==73
                pid=start_daemon()
                pending=rpc("shared_compilation_status",request=req,request_id=s.digest(req))
                assert pending["state"]=="pending"
            # Exercise the same bounded reference envelope for every delta
            # after the first, preserving the full logical request identity.
            if i and not via_box:
                raw=json.dumps(req["output_inventory"],sort_keys=True,separators=(",",":"),allow_nan=False).encode()
                compact={k:v for k,v in req.items() if k!="output_inventory"}
                compact["inventory_ref"]=dict(kind="package-result-v1",rows_sha256=hashlib.sha256(raw).hexdigest(),
                    rows_bytes=len(raw),rows_count=len(req["output_inventory"]))
                integrated=rpc("shared_compilation_call",request=compact,request_id=s.digest(req))
                assert rpc("shared_compilation_status",request=compact,request_id=s.digest(req))==integrated
            else:integrated=call(req)
            assert call(req)==integrated
            historical=rpc("shared_build_observe",**common)
            assert historical["terminal"]==terminal["terminal"] and historical["io"]==terminal["io"]
            assert (f.root/"usr/bin"/package).read_text()==package
            assert (f.root/"usr/bin/compiler").stat().st_ino==original_inode
            previous=package
        info=rpc("shared_compilation_root_status",root_id=f.rid)
        assert info["import_io"]["completed_full_imports"]==1
        assert len(info["integrations"])==count
        assert info["import_io"]["hash_bytes"]==0
        assert rows(f.source,True)==f.original
        final=call(dict(operation="release",root_id=f.rid,reason="complete",prefix=info["prefix"]))
        assert final["state"]=="released"
        status=rpc("shared_compilation_root_status",root_id=f.rid)
        assert status["footprint_absent"] is True and status["cleanup_verified"] is True and not f.root.exists()
        assert len(status["jobs"])==count and all(j["resources_released"] for j in status["jobs"])
        if via_box:
            assert control.shared_reclamation_status(f.rid)["cleanup_verified"] is True
        print("ZOG_SHARED_PID1_PASS",json.dumps(dict(count=count,uid=uid,interrupted=cut,actual_box_client=via_box,last_job_io=terminal["io"],last_live_io=terminal["last_live_io"],final_slice_io=terminal["final_slice_io"],systemd=subprocess.check_output(
            ["systemctl","--version"],text=True).splitlines()[0],import_io=info["import_io"],
            integrations=info["integrations"],jobs=count),sort_keys=True))
    finally:
        os.kill(pid,signal.SIGTERM);os.waitpid(pid,0)
        for unit in units:
            subprocess.run(["systemctl","stop",unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            subprocess.run(["systemctl","reset-failed",unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        # Emergency fixture-only cleanup after assertions; never used as
        # success evidence. Avoid rmtree traversing a still-mounted source.
        anchor_root=approvals/"workspace-anchors"
        if anchor_root.exists():
            for target in sorted(anchor_root.rglob("*"),key=lambda p:len(p.parts),reverse=True):
                if target.name in ("source","output") and os.path.ismount(target):
                    subprocess.run(["umount",str(target)],check=True)
                elif target.name in ("source","output"):
                    # Same-device bind mounts are not always ismount().
                    if e.SharedExecution._mount_row(target):subprocess.run(["umount",str(target)],check=True)
