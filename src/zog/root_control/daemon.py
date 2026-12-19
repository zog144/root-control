import argparse
import os
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore
from pathlib import Path

from .privileged import mount, unmount
from .protocol import decode, encode
from .systemd import BusctlSystemdBackend
from .build import BuildBackend
from .events import emit
from zog.box_control.errors import PersistenceError

DEFAULT_SOCKET = Path("/run/zog/root-control.sock")

# Independently validate the public box-control wire contract at the privilege
# boundary. This is envelope metadata, never a backend request/identity field.
BUILD_RPC_CONTRACT = "zog-build-inherited-peer-v2"
_BUILD_RPC_FIELDS = {
    "build_register": {"resource_id", "prepared_root", "source_directory",
                       "output_directory", "input_manifest_id"},
    "build_prepare": {"job_id", "request"},
    "build_start": {"job_id", "request"},
    "build_observe": {"job_id", "build_root_id"},
    "build_cleanup": {"job_id", "build_root_id"},
    "build_cancel": {"job_id", "build_root_id", "expected_invocation_id"},
    "build_release": {"build_root_id"},
    "build_forget": {"build_root_id"},
}


class RootControlDaemon:
    def __init__(self, socket_path, *, systemd_backend=None, journal_barrier=None,
                 socket_group_gid=None, shared_execution=None):
        self.socket_path = Path(socket_path)
        if (socket_group_gid is not None and
                (type(socket_group_gid) is not int or socket_group_gid < 1 or socket_group_gid >= 2**31)):
            raise ValueError("root-control socket group must be an explicit positive numeric GID")
        self.socket_group_gid = socket_group_gid
        self.systemd = systemd_backend or BusctlSystemdBackend()
        self.build = BuildBackend(self.systemd, journal_barrier=journal_barrier)
        # Explicit protected configuration or disposable constructor injection.
        self.shared = shared_execution
        if self.shared is not None:
            if (self.shared.systemd is not self.systemd or self.shared.ordinary.systemd is not self.systemd
                    or self.shared.journal_barrier is not journal_barrier
                    or self.shared.ordinary.journal_barrier is not journal_barrier):
                raise ValueError("shared and ordinary daemon backends must share manager and barrier")
            self.build = self.shared.ordinary

    def _protect_socket(self):
        # Socket administration is privileged: group grants full controller
        # mechanism access, so only the trusted project-controller group is
        # suitable. The role producer must use box-control's narrow broker.
        if self.socket_group_gid is not None:
            os.chown(self.socket_path, -1, self.socket_group_gid)
        os.chmod(self.socket_path, 0o660)

    def serve(self):
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(self.socket_path))
            self._protect_socket()
            server.listen(16)
            # Inspection readers never use the shared systemd backend/job connection.
            with ThreadPoolExecutor(max_workers=1) as mutations, ThreadPoolExecutor(max_workers=2) as logs:
                workers = (mutations, logs)
                slots = (BoundedSemaphore(8), BoundedSemaphore(2))
                while True:
                    conn, _ = server.accept()
                    try:
                        # Capture kernel credentials on the accepted Unix socket.
                        # A request field is never used as an execution identity.
                        kernel_peer = self._kernel_peer(conn)
                        request = decode(conn, deadline=time.monotonic() + 10.0)
                        self._dispatch(conn, request, workers, slots, peer=kernel_peer)
                    except Exception as exc:
                        with conn:
                            self._respond(conn, {"ok": False, "error": str(exc)})

    @staticmethod
    def _respond(conn, response, *, operation=None, resource_id=None):
        try:
            conn.settimeout(5.0)
            conn.sendall(encode(response))
        except OSError:
            emit("root-control-response-undelivered", operation=operation, resource_id=resource_id)

    @staticmethod
    def _kernel_peer(conn):
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                              struct.calcsize('3i'))
        if len(raw) != struct.calcsize('3i'):
            raise PermissionError('Unix socket peer credentials unavailable')
        pid, uid, gid = struct.unpack('3i', raw)
        if pid <= 0 or uid < 0 or gid < 0:
            raise PermissionError('invalid Unix socket peer credentials')
        return (uid, gid)

    def _dispatch(self, conn, request, workers, slots, *, peer=None):
        lane = 1 if request.get('operation') in {'application_logs', 'build_job_logs', 'application_processes', 'application_runtime_mounts', 'application_runtime_credentials', 'build_job_processes', 'workspace_verify', 'build_registration_status', 'issuer_observe', 'issuer_inspect_result'} else 0
        if not slots[lane].acquire(blocking=False):
            with conn:
                self._respond(conn, {"ok": False, "error": "root-control lane busy; retry later"})
            return
        try:
            workers[lane].submit(self._serve_request, conn, request, slots[lane], time.monotonic(), peer)
        except BaseException:
            slots[lane].release()
            conn.close()
            raise

    def _serve_request(self, conn, request, slot, queued_at=None, peer=None):
        started = time.monotonic()
        registration = request.get('operation') == 'build_register'
        starting_service = request.get('operation') == 'systemd_start_service'
        rid = request.get('resource_id')
        # Do not echo arbitrary client strings into diagnostics.
        rid = rid if isinstance(rid, str) and len(rid) == 32 and all(c in '0123456789abcdef' for c in rid) else None
        if registration:
            emit('build-registration-start', resource_id=rid,
                 queued_seconds=started-(queued_at if queued_at is not None else started))
        if starting_service:
            emit('systemd-start-service-dispatched',
                 queued_seconds=round(started-(queued_at if queued_at is not None else started), 6))
        try:
            with conn:
                try:
                    response = self.handle(request, peer=peer)
                except Exception as exc:
                    response = {"ok": False, "error": str(exc), "storage_failure": isinstance(exc, PersistenceError), "code": getattr(exc, "code", None)}
                if registration:
                    emit('build-registration-finish', resource_id=rid, ok=response.get('ok') is True,
                         elapsed_seconds=time.monotonic()-started)
                if starting_service:
                    emit('systemd-start-service-handler-finished',
                         rpc_ok=response.get('ok') is True,
                         elapsed_seconds=round(time.monotonic()-started, 6))
                self._respond(conn, response,
                              operation=('build_register' if registration else
                                         'systemd_start_service' if starting_service else None),
                              resource_id=rid)
        finally:
            slot.release()

    def handle(self, request, *, peer=None):
        if self.shared is not None:
            with self.shared.guard(request):
                if self.shared.is_shared(request.get("operation")):
                    return {"ok":True,"result":self.shared.dispatch(request,peer=peer)}
                return self._handle(request,peer=peer)
        return self._handle(request,peer=peer)

    def _handle(self, request, *, peer=None):
        operation = request.get("operation")
        if operation in _BUILD_RPC_FIELDS:
            # Only SO_PEERCRED, captured on the connection before queuing,
            # grants access to build operations. It cannot be set in JSON.
            from .build import authenticated_build_peer
            selected = authenticated_build_peer(peer)
            if set(request) & {'_peer', 'peer', 'peer_identity', 'execution_user_id',
                               'execution_group_id', 'User', 'Group'}:
                raise ValueError('caller-selected build identity is forbidden')
            if (type(request.get("build_contract")) is not str
                    or request["build_contract"] != BUILD_RPC_CONTRACT):
                raise ValueError("unsupported inherited build RPC contract")
            expected = _BUILD_RPC_FIELDS[operation] | {
                "operation", "project_root", "build_contract"}
            if set(request) != expected:
                raise ValueError("unsupported inherited build RPC fields")
            project = request["project_root"]
            if (type(project) is not str or "\0" in project
                    or not Path(project).is_absolute()):
                raise ValueError("invalid inherited build RPC Project root")
            arguments = {k: v for k, v in request.items()
                         if k not in ("operation", "build_contract")}
            arguments["_peer"] = selected
            return {"ok": True, "result": getattr(self.build, operation[6:])(**arguments)}
        if operation in {"application_processes", "build_job_processes"}:
            from .processes import inspect
            allowed = ({"project_root", "runtime_id", "program", "limit"} if operation == "application_processes"
                       else {"project_root", "job_id", "limit"})
            arguments = {k:v for k,v in request.items() if k != "operation"}
            if not set(arguments) <= allowed:
                raise ValueError("unsupported process inspection arguments")
            return {"ok": True, "result": inspect(**arguments)}
        if operation == "execution_identity_resolve":
            from .identities import resolve
            if set(request) != {"operation", "project_root", "application"}:
                raise ValueError("invalid execution identity resolution request")
            return {"ok": True, "result": resolve(request["project_root"], request["application"])}
        if operation == "application_runtime_credentials":
            from .credentials import inspect_runtime_credentials
            arguments = {k: v for k, v in request.items() if k != "operation"}
            if (not {"project_root", "runtime_id"} <= set(arguments)
                    or not set(arguments) <= {"project_root", "runtime_id", "limit"}):
                raise ValueError("unsupported runtime credential inspection arguments")
            return {"ok": True, "result": inspect_runtime_credentials(**arguments)}
        if operation == "issuer_inspect_result":
            if set(request) != {"operation", "project_root", "request_id"}:
                raise ValueError("invalid selected issuer inspection arguments")
            from .issuer_inspection_result import read_selected_inspection
            return {"ok": True, "result": read_selected_inspection(
                project_root=request["project_root"], request_id=request["request_id"],
            )}
        if operation == "issuer_observe":
            if set(request) != {"operation", "project_root", "request_id"}:
                raise ValueError("invalid privileged issuer inspection arguments")
            from .issuer_observation import observe_issuer_request
            return {"ok": True, "result": observe_issuer_request(
                project_root=request["project_root"], request_id=request["request_id"],
            )}
        if operation == "application_runtime_mounts":
            from .mounts import inspect_runtime_mounts
            arguments = {k:v for k,v in request.items() if k != "operation"}
            if set(arguments) != {"project_root", "runtime_id"}:
                raise ValueError("unsupported runtime mount inspection arguments")
            return {"ok": True, "result": inspect_runtime_mounts(**arguments)}
        if operation == 'build_registration_status':
            # Read-only historical/absent status is deliberately unversioned.
            if set(request) != {"operation", "project_root", "resource_id"}:
                raise ValueError("unsupported build registration status fields")
            return {'ok': True, 'result': self.build.registration_status(
                project_root=request['project_root'], resource_id=request['resource_id'])}
        if operation == "build_job_logs":
            from .journal import read_build_logs
            return {"ok": True, "result": read_build_logs(**{k:v for k,v in request.items() if k != "operation"})}
        if operation == "application_logs":
            from .journal import read_logs
            return {"ok": True, "result": read_logs(**{k:v for k,v in request.items() if k != "operation"})}
        if operation == "ping":
            return {"ok": True}
        if operation == "mount":
            mount(
                request["source"], request["target"], request["filesystem"],
                int(request.get("flags", 0)), request.get("data")
            )
            return {"ok": True}
        if operation == "unmount":
            unmount(request["target"], int(request.get("flags", 0)))
            return {"ok": True}
        if operation == "application_storage_sync":
            self.systemd.sync_application_storage(project_root=request['project_root'],
                application=request['application'], storage_id=request['storage_id'])
            return {"ok": True, "result": None}
        if operation == "application_storage_delete":
            self.systemd.delete_application_storage(project_root=request['project_root'],
                application=request['application'], storage_id=request['storage_id'])
            return {"ok": True, "result": None}
        if operation in {'workspace_prepare', 'workspace_verify'}:
            from .workspace import WorkspaceBackend
            backend = WorkspaceBackend(BusctlSystemdBackend() if operation == 'workspace_verify' else self.systemd)
            return {"ok": True, "result": getattr(backend, operation[10:])(**{k:v for k,v in request.items() if k != 'operation'})}
        if operation == "systemd_version":
            return {"ok": True, "result": self.systemd.version()}
        if operation == "systemd_start_slice":
            self.systemd.start_slice(
                project_root=request["project_root"],
                slice_name=request["slice_name"],
                description=request["description"],
            )
            return {"ok": True}
        if operation == "systemd_start_service":
            self.systemd.start_service(
                project_root=request["project_root"],
                generation=request["generation"],
                definition=request["definition"],
            )
            return {"ok": True}
        if operation == "systemd_observe":
            result = self.systemd.observe(
                project_root=request["project_root"], unit_name=request["unit_name"]
            )
            return {"ok": True, "result": result}
        if operation == "systemd_kill":
            self.systemd.kill(
                project_root=request["project_root"],
                unit_name=request["unit_name"],
                signal_number=int(request["signal_number"]),
            )
            return {"ok": True}
        if operation == "systemd_stop":
            self.systemd.stop(
                project_root=request["project_root"], unit_name=request["unit_name"]
            )
            return {"ok": True}
        if operation == "systemd_release":
            self.systemd.release(project_root=request["project_root"], unit_name=request["unit_name"])
            return {"ok": True}
        if operation == "systemd_release_runtime_root":
            self.systemd.release_runtime_root(
                project_root=request["project_root"],
                runtime_id=request["runtime_id"],
            )
            return {"ok": True}
        if operation == "systemd_reset_failed":
            self.systemd.reset_failed(
                project_root=request["project_root"], unit_name=request["unit_name"]
            )
            return {"ok": True}
        raise ValueError(f"unsupported operation: {operation!r}")


def main():
    # Help must exit before any privileged or configured daemon startup.
    argparse.ArgumentParser(
        prog="root-control", description="Zog privileged local execution daemon"
    ).parse_args()

    # Environment override is for root-control deployment/testing only. The
    # box-control public API itself has no environment-variable configuration.
    socket_path = os.environ.get("ROOT_CONTROL_SOCKET", str(DEFAULT_SOCKET))
    barrier = None
    if os.environ.get('ROOT_CONTROL_JOURNAL_BARRIER') == '1':
        from .journal_barrier import JournalBarrier
        barrier = JournalBarrier()
        barrier.start()
    gid_setting = os.environ.get("ROOT_CONTROL_SOCKET_GID")
    if gid_setting is not None and (not gid_setting.isascii() or not gid_setting.isdecimal()):
        raise ValueError("ROOT_CONTROL_SOCKET_GID must be a numeric GID")
    socket_group_gid = int(gid_setting) if gid_setting is not None else None
    from .shared_startup import configured_daemon
    with configured_daemon(socket_path,journal_barrier=barrier,
                           socket_group_gid=socket_group_gid) as daemon:
        daemon.serve()


if __name__ == "__main__":
    main()
