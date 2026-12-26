# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""A cleanup after the `up` that fails keeps the exit of a launch that left a
container out (75, with its report) and stops any other launch.

noomesh-start.sh runs three such cleanups: stop the trellion container when it
is off, stop the voice containers when they are off, remove the monitoring
containers of a lean install. noomesh-restart.sh --force runs the last one
only. Both run them through noo_cleanup_keeping_75
(scripts/lib-stuck-container.sh).

Start, `restart --force` and rebuild also ask Docker for its runtimes: with a
bound, then once more with a bound three times as long. Without an answer they
stop, with every container as it was.

The tests run the REAL launchers in a scratch install against the fake `docker`
of tests/fake_docker_held.py, first on PATH. Nothing real is touched.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

from tests.test_launcher_held_container import HUNG, Install
from tests.test_launcher_starts_on_cpu import SMI_OK, _edit, _install, _rebuild, _run, _ups

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
START, RESTART, REBUILD = "noomesh-start.sh", "noomesh-restart.sh", "noomesh-rebuild.sh"
SLOW = "Docker is slow to answer `docker info`; waiting up to %d s more"
STOPPED = "ERROR: the launcher stopped"
REPORT = ["ollama-embed", f"{HUNG} gpu"]

# The docker call of each cleanup, as a `case` pattern over " <args> ", and the
# function that makes it.
CALL = {
    "trellion": ('*" ps -q trellion "*', "addons_compose_stop_intended"),
    "voice": ('*" ps -q whisper piper "*', "addons_compose_stop_intended"),
    "lean": ('" stop gf0000000088 "', "monitoring_remove_when_lean"),
}
# In front of the fake docker: one call it refuses, noted in a file.
REFUSES = """#!/bin/sh
case " $* " in
  %s) echo "$*" >> "${0%%/*}/refused"; exit 1 ;;
esac
exec "${0%%/*}/docker.fake" "$@"
"""
NOO = """#!/bin/sh
case "$1 $2 $3" in
  "config launch-render addons") echo "%s"; exit 0 ;;
  "config launch-render monitoring") echo "%s"; exit 0 ;;
esac
cat >/dev/null 2>&1 || true
exit 0
"""


def _launch(tmp: Path, script: str, off: str, *, held: bool, lib: str = ""):
    """`script` over the whole stack with `off` switched off and its cleanup's
    docker call refused; `held`: the GPU does not answer the embedder. `lib` is
    added at the end of this install's lib-config.sh."""
    grafana = {"id": "gf0000000088", "name": "noo-grafana", "service": "grafana", "project": "noomesh", "status": "running"}
    ins = Install(tmp, held=False, extra_containers=[grafana])
    # A card that answers, so the embedder is asked to start with the GPU.
    (ins.bin / "nvidia-smi").write_text("#!/bin/sh\necho 0\n")
    (ins.bin / "docker").rename(ins.bin / "docker.fake")
    (ins.bin / "docker").write_text(REFUSES % CALL[off][0])
    (ins.bin / "noo").write_text(NOO % ("trellion=0" if off == "trellion" else "", "lean" if off == "lean" else ""))
    for name in ("nvidia-smi", "docker", "noo"):
        (ins.bin / name).chmod(0o755)
    if lib:
        with (ins.work / "scripts" / "lib-config.sh").open("a") as f:
            f.write("\n" + lib + "\n")
    args = ["--force"] if script == RESTART else []
    p, _, _ = ins.run(script, *args, env={"FAKE_GPU_BAD": "ollama-embed" if held else ""})
    refused = ins.bin / "refused"
    return p, p.stdout + p.stderr, refused.read_text().splitlines() if refused.exists() else []


def _report(tmp: Path) -> list[str]:
    f = tmp / "report"
    return f.read_text().splitlines() if f.exists() else []


@pytest.mark.parametrize("off", sorted(CALL))
def test_a_held_start_keeps_its_exit_when_a_cleanup_fails(tmp_path, off):
    p, out, refused = _launch(tmp_path, START, off, held=True)
    assert p.returncode == 75, out
    assert _report(tmp_path) == REPORT, out
    assert refused, "the cleanup ran, and its docker call failed"
    assert STOPPED not in out, out


@pytest.mark.parametrize("off", sorted(CALL))
def test_a_clean_start_stops_when_a_cleanup_fails(tmp_path, off):
    p, out, refused = _launch(tmp_path, START, off, held=False)
    assert p.returncode not in (0, 75), out
    assert refused and STOPPED in p.stderr, out
    assert _report(tmp_path) == [], out


def test_a_held_restart_keeps_its_exit_when_the_monitoring_cleanup_fails(tmp_path):
    p, out, refused = _launch(tmp_path, RESTART, "lean", held=True)
    assert p.returncode == 75 and _report(tmp_path) == REPORT, out
    assert "Restarted WITHOUT ollama-embed" in out, out
    assert refused, "the cleanup ran, and its docker call failed"


@pytest.mark.parametrize("off", ["trellion", "voice"])
def test_a_held_restart_makes_no_switched_off_stop_and_keeps_its_exit(tmp_path, off):
    p, out, refused = _launch(tmp_path, RESTART, off, held=True)
    assert p.returncode == 75 and _report(tmp_path) == REPORT, out
    assert "Restarted WITHOUT ollama-embed" in out, out
    assert not refused, "a restart has no stop for a service that is switched off"


@pytest.mark.parametrize("script", [START, RESTART])
@pytest.mark.parametrize("held", [True, False])
def test_a_cleanup_that_returns_a_failure(tmp_path, script, held):
    p, out, _ = _launch(tmp_path, script, "lean", held=held, lib="monitoring_remove_when_lean() { return 4; }")
    warned = "WARNING: monitoring_remove_when_lean did not finish (exit 4)" in p.stderr
    if held:
        assert p.returncode == 75 and warned and _report(tmp_path) == REPORT, out
    else:
        assert p.returncode == 4 and not warned and _report(tmp_path) == [], out
        said = STOPPED if script == START else "a leftover monitoring container could not be cleaned up (exit 4)"
        assert said in p.stderr and "Services restarted\n" not in out, out


def test_both_launchers_share_one_guard():
    lib = (SCRIPTS / "lib-stuck-container.sh").read_text()
    assert lib.count("\nnoo_cleanup_keeping_75() {\n") == 1
    for name, calls in ((START, 3), (RESTART, 1)):
        src = (SCRIPTS / name).read_text()
        assert "keeping_75() {" not in src, f"{name} has a guard of its own"
        assert src.count("noo_cleanup_keeping_75 ") == calls, name


# ── Docker does not say which runtimes it has ──

def _asks(calls) -> int:
    return sum(c.startswith("info ") for c in calls)


def _whole(ins: Install, script: str, **env):
    """The whole stack with `script`. The rebuild builds the gateway with the
    headroom step on, which removes a running inference backend."""
    if script == REBUILD:
        return _rebuild(ins, "gateway", NOO_REBUILD_FREE_BACKENDS="1", **env)
    return _run(ins, script, *(["--force"] if script == RESTART else []), **env)


def _with_backend(tmp: Path) -> Install:
    ins = _install(tmp, SMI_OK)
    return _edit(ins, "vllm", status="running")


@pytest.mark.parametrize("script", [START, RESTART, REBUILD])
def test_a_docker_that_never_says_its_runtimes_stops_the_launch_with_every_container_as_it_was(tmp_path, script):
    ins = _with_backend(tmp_path)
    before = ins.state()["containers"]
    p, out, calls = _whole(ins, script, FAKE_INFO_HANGS="1")
    assert p.returncode == 1, out
    assert p.stderr.count(SLOW % 3) == 1 and _asks(calls) == 2, out
    assert "Docker did not answer `docker info` within 1 s, nor within 3 s more" in p.stderr, out
    assert "Docker did not say which runtimes it has: nothing was " in p.stderr, out
    assert not _ups(calls) and ins.state()["containers"] == before, calls


@pytest.mark.parametrize("script", [START, RESTART, REBUILD])
def test_a_slow_docker_info_is_said_and_the_launch_goes_on(tmp_path, script):
    ins = _with_backend(tmp_path)
    # 2 s, then 6 s: room for a loaded host on both sides of the 4 s answer.
    p, out, calls = _whole(ins, script, FAKE_INFO_SECS="4", NOO_DOCKER_REPROBE_SECS="2")
    assert p.returncode == 0, out
    assert p.stderr.count(SLOW % 6) == 1 and _asks(calls) == 2, out
    assert _ups(calls) and "no nvidia container runtime" not in out, out
    if script == REBUILD:
        removed = [i for i, c in enumerate(calls) if c.startswith("rm -f ") and "noo-vllm" in c]
        assert removed, f"the headroom step runs in this set-up: {calls}"
        assert max(i for i, c in enumerate(calls) if c.startswith("info ")) < removed[0], calls


@pytest.mark.parametrize("script", [START, RESTART, REBUILD])
def test_a_docker_info_ended_by_a_signal_is_no_answer(tmp_path, script):
    ins = _with_backend(tmp_path)
    before = ins.state()["containers"]
    p, out, calls = _whole(ins, script, FAKE_INFO_SIGNAL=str(int(signal.SIGKILL)))
    assert p.returncode == 1, out
    assert "`docker info` was ended by a signal (exit 137)" in p.stderr and _asks(calls) == 1, out
    assert not _ups(calls) and ins.state()["containers"] == before, calls


def _in_a_group_of_its_own(ins: Install, script: str, **env) -> subprocess.Popen:
    env = ins.env({"FAKE_RUNTIMES": '{"nvidia":{}}', "NOO_DEFAULT_PROFILE": "standalone", "NOO_DOCKER_REPROBE_SECS": "20", **env})
    return subprocess.Popen(["bash", f"scripts/{script}", *(["--force"] if script == RESTART else [])], cwd=ins.work, env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True,
                            # a job in the background starts with INT ignored
                            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))


@pytest.mark.parametrize("script", [START, RESTART])
def test_a_docker_info_that_was_terminated_ends_the_launcher_as_an_interrupt_does(tmp_path, script):
    ins = _with_backend(tmp_path)
    before = ins.state()["containers"]
    p = _in_a_group_of_its_own(ins, script, FAKE_INFO_SIGNAL=str(int(signal.SIGTERM)))
    try:
        out, err = p.communicate(timeout=60)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    assert p.returncode == -signal.SIGINT and STOPPED not in err, (p.returncode, out, err)
    assert _asks(ins.calls()) == 1 and not _ups(ins.calls()) and ins.state()["containers"] == before, ins.calls()


@pytest.mark.parametrize("script", [START, RESTART])
def test_an_interrupt_while_docker_is_asked_stops_the_launcher(tmp_path, script):
    """Ctrl-C reaches the launcher's process group: here a group of its own."""
    ins = _with_backend(tmp_path)
    before = ins.state()["containers"]
    p = _in_a_group_of_its_own(ins, script, FAKE_INFO_HANGS="1")
    try:
        end = time.monotonic() + 60
        while not _asks(ins.calls()) and time.monotonic() < end:
            assert p.poll() is None, p.communicate()
            time.sleep(0.05)
        assert _asks(ins.calls()), "it asked"
        os.killpg(p.pid, signal.SIGINT)
        out, err = p.communicate(timeout=30)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    assert p.returncode == -signal.SIGINT, (p.returncode, out, err)
    assert STOPPED not in err and "ended by a signal" not in err, err
    assert _asks(ins.calls()) == 1 and not _ups(ins.calls()) and ins.state()["containers"] == before, ins.calls()


def test_a_docker_info_that_fails_reads_as_no_nvidia_runtime(tmp_path):
    ins = _install(tmp_path, SMI_OK)
    (ins.bin / "docker").rename(ins.bin / "docker.fake")
    (ins.bin / "docker").write_text(REFUSES % '" info "*')
    (ins.bin / "docker").chmod(0o755)
    p, out, calls = _run(ins)
    assert p.returncode == 0, out
    assert "no nvidia container runtime" in out and "--scale nvidia-exporter=0" in _ups(calls)[0], out
