"""Run against the installed console script, outside the source checkout."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch


def main():
    from zog.root_control import daemon

    prefix = Path(sys.prefix).resolve()
    executable = prefix / "bin/root-control"
    assert Path(daemon.__file__).resolve().is_relative_to(prefix)
    assert executable.is_file()
    assert os.geteuid() != 0, "run the CLI regression as an unprivileged user"

    protected = tuple(map(Path, (
        "/run/zog/root-control.sock",
        "/run/zog-journal-broker/socket",
        "/var/lib/zog/build-resources",
        "/var/lib/zog/shared-build-resources",
        "/var/lib/zog/shared-build-approvals",
        "/var/lib/zog/journal-barriers",
        "/etc/zog/shared-execution.json",
    )))
    assert not any(path.exists() or path.is_symlink() for path in protected)

    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        socket = work / "daemon.sock"
        env = dict(os.environ, ROOT_CONTROL_SOCKET=str(socket),
                   PYTHONDONTWRITEBYTECODE="1")
        env.pop("ROOT_CONTROL_SOCKET_GID", None)
        env.pop("ROOT_CONTROL_JOURNAL_BARRIER", None)

        for flag in ("--help", "-h"):
            # Normal environment and an enabled-broker/invalid-GID environment:
            # help must not enter either operational path.
            for enabled in (False, True):
                selected = dict(env)
                if enabled:
                    selected.update(ROOT_CONTROL_JOURNAL_BARRIER="1",
                                    ROOT_CONTROL_SOCKET_GID="not-a-gid")
                    socket.write_bytes(b"must not be unlinked")
                result = subprocess.run(
                    [str(executable), flag], env=selected, cwd=work,
                    capture_output=True, text=True, timeout=5,
                )
                assert result.returncode == 0, (flag, enabled, result)
                assert "usage: root-control" in result.stdout, result
                assert "-h, --help" in result.stdout, result
                assert not result.stderr, result
                if enabled:
                    assert socket.read_bytes() == b"must not be unlinked"
                    socket.unlink()
                assert not list(work.iterdir()), list(work.iterdir())
                assert not any(path.exists() or path.is_symlink()
                               for path in protected)
                print(f"INSTALLED_CLI_HELP_PASS {flag} broker_requested={enabled}")

        # No daemon is started: verify the existing no-argument startup
        # handoff and environment selection with a mocked context manager.
        from zog.root_control import shared_startup
        with patch.object(sys, "argv", [str(executable)]), \
                patch.dict(os.environ, dict(env, ROOT_CONTROL_SOCKET_GID="1234"),
                           clear=True), \
                patch.object(shared_startup, "configured_daemon") as configured:
            daemon.main()
            configured.assert_called_once_with(
                str(socket), journal_barrier=None, socket_group_gid=1234)
            configured.return_value.__enter__.return_value.serve.assert_called_once_with()
        print("NO_ARG_STARTUP_HANDOFF_PASS")


if __name__ == "__main__":
    main()
