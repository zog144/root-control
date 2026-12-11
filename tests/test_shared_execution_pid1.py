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

@pytest.mark.parametrize("count",[2,8])
def test_actual_shared_pipeline(make,count):
    f=make()
    f.open["package_order"]=["alpha","beta"]+[f"pkg{i}" for i in range(3,count+1)]
    c=f.project/"fixture.c";c.write_text(PROGRAM)
    subprocess.run(["gcc","-static","-O2",str(c),"-o",str(f.source/"usr/bin/fixture")],check=True)
    f.original=rows(f.source,True)
    f.manifest["outputs"]=f.original
    save(f.source.parent/"manifest.json",f.manifest)
    f.open["compiler_manifest_identity"]=s.digest(f.manifest)
    approvals=f.store.parent/"approvals";approvals.mkdir(mode=0o700)
    grant=dict(schema="zog-shared-execution-selection-v1",project=str(f.project),peer=[0,0],
               selection=f.open,project_backing=e.backing_identity(f.project,(0,0)),
               state_backing=e.backing_identity(f.project/"state",(0,0)),
               generation_inode=s.inode(f.source.stat()))
    p=approvals/(hashlib.sha256(str(f.project).encode()).hexdigest()+"-"+f.rid+".json")
    save(p,grant);p.chmod(0o600)
    socketpath=f.store.parent/"control.sock"
    pid=os.fork()
    if pid==0:
        try:
            systemd=BusctlSystemdBackend()
            ordinary=BuildBackend(systemd,directory=f.store.parent/"ordinary")
            shared=e.SharedExecution(systemd,f.store,approvals,ordinary)
            daemon=RootControlDaemon(socketpath,systemd_backend=systemd,shared_execution=shared)
            daemon.build=ordinary
            daemon.serve()
        except BaseException:
            import traceback;traceback.print_exc()
            os._exit(71)
    units=[]
    def rpc(op,*,shared=True,**kw):
        req=dict(operation=op,project_root=str(f.project),**kw)
        if shared:req["shared_contract"]=s.CONTRACT
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(60);conn.connect(str(socketpath));conn.sendall(encode(req))
            result=decode(conn,deadline=time.monotonic()+60)
        if not result["ok"]:raise SystemdBackendError(result["error"])
        return result.get("result")
    def call(req,peer=(0,0)):
        assert peer==(0,0)
        return rpc("shared_compilation_call",request=req,request_id=s.digest(req))
    f.call=call
    try:
        deadline=time.monotonic()+10
        while not socketpath.exists():
            assert time.monotonic()<deadline
            time.sleep(.05)
        with pytest.raises(SystemdBackendError,match="capability not yet accepted"):
            rpc("shared_compilation_capabilities")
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
            wkey=s.digest(work);wid=wkey[:32];jid=f"{i+1:032x}"
            common=dict(root_id=f.rid,workspace_id=wid,workspace_request=wkey,job_id=jid)
            command=dict(build_root_id=f.rid,source_workspace_id=wid+"-source",
                output_workspace_id=wid+"-output",command=["/usr/bin/fixture",package,previous],
                environment={"PATH":"/usr/bin"},working_directory="/image-build/source",
                startup_timeout_seconds=15,execution_timeout_seconds=20,
                termination_grace_seconds=3,resource_limits={"thread-count-maximum":32,
                "memory-maximum-bytes":128*1024*1024},read_only_root=True,network_access=False)
            prepared=rpc("shared_build_prepare",**common,request=command)
            assert prepared["request"]==command
            units.extend([prepared["unit_name"],prepared["slice_name"]])
            rpc("shared_build_start",**common,request=command)
            with pytest.raises(SystemdBackendError,match="start already attempted"):
                rpc("shared_build_start",**common,request=command)
            release=dict(operation="workspace-release",root_id=f.rid,package=package,workspace_request=wkey)
            with pytest.raises(SystemdBackendError,match="cleanup unproven"):call(release)
            live=rpc("shared_build_observe",**common)
            assert live.get('child_identity',{}).get('euid')==0
            assert live.get('child_identity',{}).get('egid')==0
            write(p/'source/proceed','go')
            deadline=time.monotonic()+30
            while True:
                try:observed=rpc("shared_build_observe",**common)
                except SystemdBackendError as exc:
                    if str(exc)!='live build child PID/cgroup unavailable':raise
                    assert time.monotonic()<deadline
                    time.sleep(.1);continue
                if observed.get("shared_terminal"):break
                assert time.monotonic()<deadline,observed
                time.sleep(.1)
            assert observed["shared_terminal"]["success"] is True
            assert observed["properties"]
            assert dict(observed["properties"])["RootDirectory"]==str(f.root)
            assert rpc("shared_build_cleanup",**common) is True
            assert rpc("shared_build_cleanup",**common) is True
            terminal=rpc("shared_build_observe",**common)
            assert terminal["terminal"]["success"] is True and "io" in terminal
            released=call(release)
            result=dict(inputs=inputs,outputs=rows(p/"output",False));result["identity"]=s.digest(result)
            save(p/"result.json",result)
            replacement=({"policy":s.REPLACEMENT,"packages":{package:f.manifest["packages"][package]["identity"]}}
                         if package in f.manifest["packages"] else {})
            req=dict(operation="integrate",root_id=f.rid,package=package,index=i,prefix=work["prefix"],
                output=str(p/"output"),result_identity=result["identity"],output_inventory=result["outputs"],
                replacement=replacement,workspace_release=s.digest(released))
            integrated=call(req);assert call(req)==integrated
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
        assert status["footprint_absent"] is True and not f.root.exists()
        print("ZOG_SHARED_PID1_PASS",json.dumps(dict(count=count,systemd=subprocess.check_output(
            ["systemctl","--version"],text=True).splitlines()[0],import_io=info["import_io"],
            integrations=info["integrations"],jobs=count),sort_keys=True))
    finally:
        os.kill(pid,signal.SIGTERM);os.waitpid(pid,0)
        for unit in units:
            subprocess.run(["systemctl","stop",unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            subprocess.run(["systemctl","reset-failed",unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
