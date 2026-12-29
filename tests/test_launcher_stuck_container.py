# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""One unkillable container must not take the whole stack down
(scripts/lib-stuck-container.sh; controller ctrl, 2026-10-20).

`docker compose up --force-recreate` failed with "cannot stop container: <id>:
tried to kill container, but did not receive an exit event" for
noo-ollama-embed and aborted, leaving every service Created. The launcher
must name the stuck service, start every OTHER service, and exit 75 so
`noo upgrade` can say "stack up except <service>". Any other failure keeps
compose's own exit code, and a clean `up` stays silent.

A fake `docker` on PATH stands in for the daemon; nothing real is touched.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import textwrap
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts"
STUCK_ID = "c5bba1c9" + "0" * 56

FAKE_DOCKER = r"""#!/bin/bash
echo "$*" >> "$FAKE_LOG"
case "$*" in
  *"config --services"*) printf '%s\n' postgres redis gateway ollama-embed ;;
  "inspect -f {{.Name}} "*) echo "/noo-ollama-embed" ;;
  "inspect -f {{ index .Config.Labels"*) echo "ollama-embed" ;;
  *" up "*" ollama-embed"*|*" up "*"--no-deps"*) [ -n "$FAKE_SECOND_UP_FAILS" ] && { echo "boom" >&2; exit 1; }; exit 0 ;;
  *" up "*) printf '%s\n' "$FAKE_UP_STDERR" >&2; exit "$FAKE_UP_RC" ;;
  *) exit 0 ;;
esac
"""


def _run(tmp_path: Path, up_stderr: str, up_rc: int = 1, second_fails: bool = False):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    d = bin_dir / "docker"
    d.write_text(FAKE_DOCKER)
    d.chmod(0o755)
    log = tmp_path / "docker.log"
    report = tmp_path / "report"
    script = textwrap.dedent(f"""
        . {SCRIPTS}/lib-ui.sh
        . {SCRIPTS}/lib-stuck-container.sh
        noo_compose_up_isolating_stuck compose -f a.yml --profile controller up -d --force-recreate --scale node-agent=0
        echo "RC=$?"
    """)
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "FAKE_LOG": str(log),
        "FAKE_UP_STDERR": up_stderr,
        "FAKE_UP_RC": str(up_rc),
        "FAKE_SECOND_UP_FAILS": "1" if second_fails else "",
        "NOO_STUCK_REPORT": str(report),
        "NO_COLOR": "1",
        "LC_ALL": "C",
    }
    p = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
    calls = log.read_text().splitlines() if log.exists() else []
    rc = int(re.search(r"RC=(\d+)", p.stdout).group(1))
    return p, calls, rc, report


STUCK_MSG = (
    f"Error response from daemon: cannot stop container: {STUCK_ID}: "
    "tried to kill container, but did not receive an exit event"
)


def test_stuck_container_starts_everything_else_and_exits_75(tmp_path):
    p, calls, rc, report = _run(tmp_path, STUCK_MSG)
    assert rc == 75, p.stdout + p.stderr
    out = p.stdout + p.stderr
    assert ("noo-ollama-embed (ollama-embed) is stuck: its process will not exit (kill -9 and docker restart "
            "cannot clear it); a reboot of this host clears it. Starting everything else.") in out
    second = [c for c in calls if " up " in f" {c} " and "--no-deps" in c]
    assert len(second) == 1, calls
    c = second[0]
    assert c.endswith("postgres redis gateway"), c
    assert "ollama-embed" not in c
    assert "-f a.yml --profile controller" in c and "--force-recreate" in c and "--scale node-agent=0" in c
    assert report.read_text().split() == ["ollama-embed", STUCK_ID]
    assert not any(x.startswith("rename") or " kill" in x for x in calls), "never rename or kill"


def test_the_other_services_failing_keeps_composes_own_code(tmp_path):
    p, calls, rc, _ = _run(tmp_path, STUCK_MSG, second_fails=True)
    assert rc == 1, p.stdout + p.stderr


def test_any_other_failure_is_passed_through_untouched(tmp_path):
    p, calls, rc, report = _run(tmp_path, "Error response from daemon: toomanyrequests", up_rc=3)
    assert rc == 3
    assert not report.exists()
    assert not any("--no-deps" in c for c in calls), "no isolation for a transient registry error"
    assert "is stuck" not in p.stdout + p.stderr


def test_a_clean_up_is_silent_and_zero(tmp_path):
    p, calls, rc, _ = _run(tmp_path, "", up_rc=0)
    assert rc == 0
    assert len([c for c in calls if " up " in f" {c} "]) == 1


def test_both_launchers_use_it_and_the_rust_code_agrees():
    for name in ("noomesh-start.sh", "noomesh-restart.sh"):
        t = (SCRIPTS / name).read_text()
        assert "lib-stuck-container.sh" in t, name
        # start's whole-stack `up` lives in lib-start-inputs.sh
        # (start_inputs_full_up), forcing only under --recreate.
        up = t
        if name == "noomesh-start.sh":
            assert re.search(r"^\s*start_inputs_full_up \$BUILD_FLAG", t, re.M), name
            up = (SCRIPTS / "lib-start-inputs.sh").read_text()
        assert re.search(r"^\s*noo_compose_up_isolating_stuck compose .* up -d .*(--force-recreate|\$START_UP_FORCE)", up, re.M), name
        assert '"$NOO_EXIT_STACK_PARTIAL"' in t
    assert "NOO_EXIT_STACK_PARTIAL=75" in (SCRIPTS / "lib-stuck-container.sh").read_text()
    assert "lib-stuck-container.sh" in (REPO_ROOT / "noo-cli" / "build.rs").read_text()


# The third shape (a container Docker does not answer for at all, 2026-11-25) is
# tested end to end in tests/test_launcher_held_container.py.


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="reads /proc")
@pytest.mark.parametrize("stubborn", [False, True])
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_an_interrupted_launcher_ends_the_docker_call_it_waits_for(tmp_path, sig, stubborn):
    # Ctrl+C reaches the launcher's group; the bounded call has a session of its
    # own and no longer holds the compose lock, so it must not go on alone.
    docker = tmp_path / "docker"
    docker.write_text("#!/bin/bash\n" + ("trap '' TERM INT\n" if stubborn else "")
                      + f'echo "$$" > {tmp_path}/pid.tmp && mv {tmp_path}/pid.tmp {tmp_path}/pid\nwhile :; do sleep 0.2; done\n')
    docker.chmod(0o755)
    tmp = tmp_path / "t"
    tmp.mkdir()
    p = subprocess.Popen(
        ["bash", "-c", f". {SCRIPTS}/lib-stuck-container.sh; _noo_bounded 120 docker compose stop redis; echo WENT_ON"],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "TMPDIR": str(tmp)}, stdout=subprocess.PIPE, text=True, start_new_session=True,
        # bash cannot trap a signal it was started with as ignored, as a job in the background is
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))

    def alive(pid: str) -> bool:
        try:
            return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
        except OSError:
            return False

    end = time.monotonic() + 60
    while not (tmp_path / "pid").exists() and time.monotonic() < end:
        time.sleep(0.05)
    pid = (tmp_path / "pid").read_text().strip()
    assert alive(pid)
    try:
        os.killpg(p.pid, sig)
        out, _ = p.communicate(timeout=60)
        while alive(pid) and time.monotonic() < end + 60:
            time.sleep(0.05)
        assert not alive(pid), "the docker call goes on without its launcher"
    finally:
        if alive(pid):
            os.kill(int(pid), signal.SIGKILL)
    assert p.returncode == 143 and "WENT_ON" not in out
    assert list(tmp.iterdir()) == []


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="signals process groups as Linux does")
@pytest.mark.parametrize("stubborn", [False, True])
@pytest.mark.parametrize("strict", ["", "set -eu; "])
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_an_interrupted_call_removes_its_temp_folder_after_its_waiter_has_ended(tmp_path, sig, strict, stubborn):
    # The waiter is the subshell that writes the call's status into the temp
    # folder: the parent of the fake docker. The fake mv keeps it at that write
    # for a moment; the fake rm notes whether it is still there. A docker that is
    # not stubborn ends on TERM: the KILL that follows then finds nothing, and
    # under the caller's `set -e` the folder is removed all the same.
    def stub(name: str, body: str) -> None:
        (tmp_path / name).write_text("#!/bin/bash\n" + body)
        (tmp_path / name).chmod(0o755)

    stub("docker", ("trap '' TERM INT\n" if stubborn else "")
         + f'echo "$PPID" > {tmp_path}/w.tmp && /bin/mv {tmp_path}/w.tmp {tmp_path}/waiter\nexec sleep 60\n')
    stub("mv", 'sleep 0.3\nexec /bin/mv "$@"\n')
    stub("rm", f'if kill -0 "$(cat {tmp_path}/waiter)" 2>/dev/null; then echo running; else echo ended; fi >> {tmp_path}/waiter-at-rm\n'
               'exec /bin/rm "$@"\n')
    tmp = tmp_path / "t"
    tmp.mkdir()
    p = subprocess.Popen(
        ["bash", "-c", f"{strict}. {SCRIPTS}/lib-stuck-container.sh; _noo_bounded 120 docker compose stop redis; echo WENT_ON"],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "TMPDIR": str(tmp)}, stdout=subprocess.PIPE, text=True, start_new_session=True,
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    end = time.monotonic() + 60
    while not (tmp_path / "waiter").exists() and time.monotonic() < end:
        time.sleep(0.05)
    assert (tmp_path / "waiter").exists()
    # Ctrl+C reaches the group, and the waiter ignores it; a TERM to the
    # launcher alone does not reach the waiter.
    if sig == signal.SIGINT:
        os.killpg(p.pid, sig)
    else:
        os.kill(p.pid, sig)
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 143 and "WENT_ON" not in out
    assert (tmp_path / "waiter-at-rm").read_text().split() == ["ended"]
    assert list(tmp.iterdir()) == []
