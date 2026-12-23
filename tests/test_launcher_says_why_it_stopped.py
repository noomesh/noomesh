# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""The launcher starts on CPU when the GPU driver cannot read its card, and
says why it stopped when a command fails.

scripts/noomesh-start.sh runs under `set -e`. A failing nvidia-smi is an
answer ("lost"), never the end of the script, and it is read at once: a probe
that waited for its deadline would answer "busy" and keep the GPU overlay.
The ERR and EXIT traps at the top of the launcher print one line for a command
that failed without a reason, and never change the exit status (the CLI
reads 75).

The end-to-end tests run the REAL launcher in a scratch install against the
fake `docker` of tests/fake_docker_held.py. Nothing real is touched.
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from tests.test_launcher_held_container import Install
from tests.test_launcher_nvidia_smi_bounded import PROD_DEADLINE, SMI_LOST, SMI_OK, _env

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
# The per-device query fails although the card is listed.
SMI_LISTS_ONLY = 'case "$*" in -L) echo "GPU 0: RTX 3060";; *) echo "Unknown Error" >&2; exit 255;; esac'
LOST_LINE = "the NVIDIA driver lost the GPU"
STOPPED = "ERROR: the launcher stopped"


def _under_set_e(tmp_path: Path, smi: str, call: str):
    t0 = time.monotonic()
    r = subprocess.run(
        ["/bin/bash", "-c", f'set -e; . {SCRIPTS}/lib-compose.sh; {call}; echo "STATE=$_NOO_GPU_STATE"'],
        capture_output=True, text=True, env=_env(tmp_path, smi), cwd=str(tmp_path), timeout=60,
    )
    return r, time.monotonic() - t0


# ── the probe under `set -e` ──

@pytest.mark.parametrize("call", ["_compose_gpu_probe", "compose_gpu_notice"])
def test_an_unreadable_card_is_lost_at_once_under_set_e(tmp_path, call):
    r, took = _under_set_e(tmp_path, SMI_LOST, call)
    assert r.returncode == 0 and r.stdout.strip() == "STATE=lost", r
    assert took < PROD_DEADLINE - 1, took


def test_a_card_listed_but_not_readable_is_lost_under_set_e(tmp_path):
    r, took = _under_set_e(tmp_path, SMI_LISTS_ONLY, "_compose_gpu_probe")
    assert r.returncode == 0 and r.stdout.strip() == "STATE=lost", r
    assert took < PROD_DEADLINE - 1, took


def test_a_stuck_nvidia_smi_is_busy_under_set_e(tmp_path):
    r, _ = _under_set_e(tmp_path, "trap '' TERM; sleep 30", "_compose_gpu_probe")
    assert r.returncode == 0 and r.stdout.strip() == "STATE=busy", r


# ── the launcher's traps, as written in the script ──

def _with_the_launchers_traps(tmp_path: Path, body: str):
    """The launcher's own text up to its first `source`, then `body`."""
    head = (SCRIPTS / "noomesh-start.sh").read_text().split('\nsource "$(dirname', 1)[0]
    f = tmp_path / "launcher.sh"
    f.write_text(head + "\n" + body + "\n")
    return subprocess.run(["bash", str(f)], capture_output=True, text=True, timeout=30, cwd=tmp_path)


@pytest.mark.parametrize("body,status,named", [
    ('false "$HOME"', 1, 'false "$HOME"'),
    ('f() { sh -c "exit 7"; }\nf', 7, 'sh -c "exit 7"'),
    ('x="$(exit 9)"', 9, 'x="$(exit 9)"'),
    ("no-such-command-here", 127, "no-such-command-here"),
])
def test_a_failing_command_is_named_once_and_keeps_its_status(tmp_path, body, status, named):
    r = _with_the_launchers_traps(tmp_path, body)
    assert r.returncode == status, r
    lines = [ln for ln in r.stderr.splitlines() if ln.startswith(STOPPED)]
    assert len(lines) == 1, r.stderr
    assert f"(exit {status})" in lines[0] and "launcher.sh line " in lines[0] and lines[0].endswith(": " + named), lines


def test_a_failure_inside_a_function_names_the_launchers_own_line_too(tmp_path):
    r = _with_the_launchers_traps(tmp_path, "f() {\n  false\n}\nf")
    src = (tmp_path / "launcher.sh").read_text().splitlines()
    inner, call = src.index("  false") + 1, len(src)
    assert f"at launcher.sh line {inner} (from launcher.sh line {call}): false" in r.stderr, r.stderr


@pytest.mark.parametrize("body,status", [
    ("exit 75", 75),
    ("false || exit 75", 75),
    ("echo reason >&2; exit 1", 1),
    ("f() { NOO_EXIT_SAID=1; return 3; }\nf", 3),
    ("if false; then :; fi\nfalse || true\n[ -n '' ] && echo x\nexit 0", 0),
])
def test_an_explicit_exit_and_a_clean_end_print_nothing_extra(tmp_path, body, status):
    r = _with_the_launchers_traps(tmp_path, body)
    assert r.returncode == status, r
    assert STOPPED not in r.stderr, r.stderr


# ── the whole launcher ──

def _with_smi(ins: Install, body: str) -> Install:
    f = ins.bin / "nvidia-smi"
    f.write_text("#!/bin/bash\n" + body + "\n")
    f.chmod(0o755)
    return ins


def test_the_launcher_starts_the_stack_on_cpu_when_the_card_is_unreadable(tmp_path):
    ins = _with_smi(Install(tmp_path, held=False), SMI_LOST)
    p, calls, _ = ins.run("noomesh-start.sh")
    out = p.stdout + p.stderr
    assert p.returncode == 0, out
    assert out.count(LOST_LINE) == 1 and STOPPED not in out, out
    ups = [c for c in calls if c.startswith("compose ") and " up " in f"{c} "]
    assert ups and not any("docker-compose.gpu-embed.yml" in c for c in ups), calls


def test_the_launcher_asks_for_the_gpu_when_the_card_answers(tmp_path):
    ins = _with_smi(Install(tmp_path, held=False), SMI_OK)
    p, calls, _ = ins.run("noomesh-start.sh")
    assert p.returncode == 0 and LOST_LINE not in p.stderr, p.stdout + p.stderr
    assert any("docker-compose.gpu-embed.yml" in c for c in calls if " up " in f"{c} "), calls


def test_a_refusal_that_gave_its_reason_gets_no_second_line(tmp_path):
    ins = Install(tmp_path, held=False)
    env = ins.work / ".env"
    env.write_text(env.read_text().replace("NOO_BIND_MODE=local\n", ""))
    p, _, _ = ins.run("noomesh-start.sh")
    assert p.returncode == 1 and "ERROR: NOO_BIND_MODE is not set" in p.stderr, p
    assert STOPPED not in p.stderr, p.stderr
