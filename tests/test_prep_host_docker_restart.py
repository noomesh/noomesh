# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""prep-host restarts Docker only when it must, and says what that stops.

Restarting dockerd stops every container on the machine. On a node that was
already someone's Docker host that is not harmless, and one container may not
come back. The block between `# >>> docker-restart-notice` and `# <<< docker-
restart-notice` in scripts/prep-host.sh runs here for real against shimmed
`docker` and `systemctl` (no real Docker is touched):

  - the running daemon has the nvidia runtime registered (default may stay
    runc) and daemon.json is unchanged: no restart, one line saying so;
  - a restart is needed: the running containers are named before it, and a
    container that was running and is not afterwards is named with
    `docker start <name>`; nothing is started for the owner and the exit
    status stays 0;
  - nothing was running: no list, no warning.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PREP = ROOT / "scripts" / "prep-host.sh"

# `docker info` answers $RUNTIMES (the .Runtimes JSON); `docker ps` prints $PS_NOW and switches to
# $PS_AFTER once `systemctl restart docker` has run. Every call is logged.
DOCKER_SHIM = r"""#!/bin/sh
printf 'docker %s\n' "$*" >> "$CALL_LOG"
case "$1" in
  info) printf '%s\n' "$RUNTIMES" ;;
  ps) if [ -e "$STATE/restarted" ]; then cat "$PS_AFTER"; else cat "$PS_NOW"; fi ;;
esac
exit 0
"""
SYSTEMCTL_SHIM = r"""#!/bin/sh
printf 'systemctl %s\n' "$*" >> "$CALL_LOG"
[ "$1 $2" = "restart docker" ] && : > "$STATE/restarted"
exit 0
"""


NV = '{"nvidia":{"path":"nvidia-container-runtime"},"runc":{"path":"runc"}}'
NONV = '{"runc":{"path":"runc"}}'


def _block() -> str:
    src = PREP.read_text()
    m = re.search(
        r"^# >>> docker-restart-notice[^\n]*\n(.*?)^# <<< docker-restart-notice$", src, re.S | re.M
    )
    assert m, "prep-host.sh has no '# >>> docker-restart-notice' ... '# <<< docker-restart-notice' block"
    return m.group(1)


def _run(tmp: Path, *, runtimes: str, before: str, after: str, snap: str, current: str):
    bindir = tmp / "bin"
    bindir.mkdir()
    for name, body in (("docker", DOCKER_SHIM), ("systemctl", SYSTEMCTL_SHIM)):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    (tmp / "ps_now").write_text(before)
    (tmp / "ps_after").write_text(after)
    (tmp / "snap.json").write_text(snap)
    (tmp / "daemon.json").write_text(current)
    log = tmp / "calls.log"
    log.write_text("")
    script = (
        "set -eu\n"
        "say() { printf 'prep-host: %s\\n' \"$*\"; }\n"
        + _block()
        + f'docker_restart_with_notice "{tmp}/snap.json" 0 "{tmp}/daemon.json"\n'
    )
    env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "CALL_LOG": str(log),
        "STATE": str(tmp),
        "RUNTIMES": runtimes,
        "PS_NOW": str(tmp / "ps_now"),
        "PS_AFTER": str(tmp / "ps_after"),
    }
    r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
    return r, log.read_text()


def test_already_configured_does_not_restart(tmp_path):
    r, calls = _run(tmp_path, runtimes=NV, before="web\ndb\n", after="web\ndb\n",
                    snap='{"a": 1}', current='{"a": 1}')
    assert r.returncode == 0, r.stderr
    assert "systemctl" not in calls
    assert r.stdout == "prep-host: docker already has the nvidia runtime configured; not restarting it\n"


def test_changed_config_restarts_and_names_containers_that_did_not_return(tmp_path):
    r, calls = _run(tmp_path, runtimes=NONV, before="grafana\nprometheus\n", after="grafana\n",
                    snap='{}', current='{"default-runtime": "nvidia"}')
    assert r.returncode == 0, r.stderr
    assert "systemctl restart docker" in calls
    lines = r.stdout.splitlines()
    assert lines[0] == ("prep-host: restarting docker stops and restarts the containers "
                        "running now: grafana prometheus")
    assert ("prep-host: WARNING: container prometheus was running before the docker restart "
            "and is not running now; start it with: docker start prometheus") in lines
    assert not any("container grafana" in ln for ln in lines)
    assert "docker start" not in calls  # the owner decides; nothing is started for them


def test_nvidia_registered_but_file_changed_still_restarts(tmp_path):
    r, calls = _run(tmp_path, runtimes=NV, before="", after="", snap='{}',
                    current='{"default-runtime": "nvidia"}')
    assert "systemctl restart docker" in calls


def test_all_containers_return_no_warning(tmp_path):
    r, calls = _run(tmp_path, runtimes=NONV, before="web\n", after="web\n", snap="", current="{}")
    assert r.returncode == 0
    assert "WARNING" not in r.stdout
    assert "restarting docker stops and restarts the containers running now: web" in r.stdout


def test_no_containers_running_is_quiet(tmp_path):
    r, calls = _run(tmp_path, runtimes=NONV, before="", after="", snap="", current="{}")
    assert r.returncode == 0
    assert "systemctl restart docker" in calls
    assert r.stdout == ""


def test_nvidia_registered_default_runc_unchanged_file_does_not_restart(tmp_path):
    # Runtimes lists nvidia; the default stays runc (never asked for): still configured.
    r, calls = _run(tmp_path, runtimes=NV, before="web\n", after="", snap="{}", current="{}")
    assert "systemctl" not in calls
    assert "not restarting it" in r.stdout


def test_nvidia_not_registered_restarts(tmp_path):
    r, calls = _run(tmp_path, runtimes=NONV, before="", after="", snap="{}", current="{}")
    assert "systemctl restart docker" in calls
