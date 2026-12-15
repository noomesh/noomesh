# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC
"""A caller made to wait on, or refused by, the compose lock is told who holds it.

The holder writes a record (pid, start, command name) to a sidecar beside the
lock, never into the lock file; a waiter and a timeout both print it. A record
whose process is gone, or that sits beside a free lock, is ignored.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "scripts" / "lib-compose-lock.sh"

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="flock not installed")


def _holder(tmp_path: Path, lock: Path) -> tuple[subprocess.Popen, Path]:
    """A script that takes the lock and holds it until `stop` exists."""
    stop = tmp_path / "stop"
    script = tmp_path / "hold-compose.sh"
    script.write_text(
        f'#!/bin/bash\nCOMPOSE_LOCK_FILE="{lock}"\n. "{LIB}"\nacquire_compose_lock || exit 7\n'
        f': > "{tmp_path}/taken"\nwhile [ ! -e "{stop}" ]; do sleep 0.05; done\n'
    )
    p = subprocess.Popen(["bash", str(script)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(200):
        if (tmp_path / "taken").exists():
            break
        time.sleep(0.05)
    else:
        p.kill()
        pytest.fail("the holder never took the lock")
    return p, stop


def _waiter(lock: Path, wait: int = 1) -> subprocess.CompletedProcess:
    script = f'COMPOSE_LOCK_FILE="{lock}" COMPOSE_LOCK_WAIT={wait}\n. "{LIB}"\nacquire_compose_lock\n'
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)


def test_a_waiter_and_a_timeout_name_the_holder(tmp_path: Path) -> None:
    lock = tmp_path / "noo-compose.lock"
    p, stop = _holder(tmp_path, lock)
    try:
        r = _waiter(lock)
        assert r.returncode == 1, (r.stdout, r.stderr)
        want = f"hold-compose.sh (pid {p.pid}, running "
        # once while waiting, once in the timeout text
        assert (r.stdout + r.stderr).count(want) == 2, (r.stdout, r.stderr)
        assert "lock holder: " in r.stderr
        # The lock file itself is never written; the record is owner-only.
        assert lock.stat().st_size == 0
        rec = Path(f"{lock}.holder")
        assert rec.stat().st_mode & 0o777 == 0o600
    finally:
        stop.touch()
        p.wait(timeout=10)


def test_a_dead_holders_record_is_ignored_and_replaced(tmp_path: Path) -> None:
    lock = tmp_path / "noo-compose.lock"
    rec = Path(f"{lock}.holder")
    rec.write_text("pid=2000000000\nstart=1\ncmd=gone.sh\n")
    script = (
        f'COMPOSE_LOCK_FILE="{lock}"\n. "{LIB}"\n'
        f'_compose_lock_holder_line && echo BELIEVED || echo IGNORED\n'
        f'acquire_compose_lock || exit 3\ngrep -c "pid=$$" "{rec}"\ngrep -c gone.sh "{rec}" || true\n'
    )
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = r.stdout.split()
    assert out[0] == "IGNORED", r.stdout
    assert out[1] == "1", r.stdout  # the record now names this process
    assert out[2] == "0", r.stdout  # and no longer the dead one


def test_a_record_of_a_live_process_beside_a_free_lock_is_replaced(tmp_path: Path) -> None:
    lock = tmp_path / "noo-compose.lock"
    rec = Path(f"{lock}.holder")
    rec.write_text(f"pid={os.getpid()}\nstart=1\ncmd=stale.sh\n")
    r = _waiter(lock)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert "stale.sh" not in rec.read_text()


def test_span_units_read_plainly() -> None:
    script = f'. "{LIB}"\nfor s in 0 14 60 200 3600 3900; do _compose_lock_span $s; echo; done\n'
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
    assert r.stdout.split("\n")[:6] == ["0 s", "14 s", "1 min", "3 min 20 s", "1 h", "1 h 5 min"], r.stdout


def test_the_holder_record_is_written_beside_the_lock_in_the_helper() -> None:
    sh = LIB.read_text()
    assert "_compose_lock_write_holder" in sh and ".holder" in sh
    go = (ROOT / "node-agent-go/internal/hostd/lock_unix.go").read_text()
    assert 'lock + ".holder"' in go, "hostd and the scripts must name the same sidecar"


def _line(lock: Path) -> subprocess.CompletedProcess:
    script = f'COMPOSE_LOCK_FILE="{lock}"\n. "{LIB}"\n_compose_lock_holder_line\necho\n'
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)


def test_a_record_with_control_characters_prints_one_clean_line(tmp_path: Path) -> None:
    lock = tmp_path / "noo-compose.lock"
    rec = Path(f"{lock}.holder")
    start = int(time.time()) - 38
    rec.write_bytes(f"pid={os.getpid()}\nstart={start}\ncmd=evil\x1b[31mred\x07\ncmd=second\n".encode())
    r = _line(lock)
    assert r.returncode == 0, r.stderr
    out = r.stdout.rstrip("\n")
    assert "\n" not in out and "\x1b" not in out and "\x07" not in out, repr(out)
    assert re.fullmatch(rf"evil\[31mred \(pid {os.getpid()}, running (38|39) s\)", out), repr(out)


def test_an_oversized_record_prints_one_short_line(tmp_path: Path) -> None:
    lock = tmp_path / "noo-compose.lock"
    rec = Path(f"{lock}.holder")
    start = int(time.time()) - 38
    rec.write_text(f"pid={os.getpid()}\nstart={start}\ncmd={'a' * 100000}\n")
    out = _line(lock).stdout.rstrip("\n")
    assert re.fullmatch(rf"{'a' * 64} \(pid {os.getpid()}, running (38|39) s\)", out), repr(out)


def test_a_link_or_a_record_that_does_not_parse_is_ignored(tmp_path: Path) -> None:
    lock = tmp_path / "noo-compose.lock"
    rec = Path(f"{lock}.holder")
    real = tmp_path / "real"
    real.write_text(f"pid={os.getpid()}\nstart={int(time.time())}\ncmd=x\n")
    rec.symlink_to(real)
    assert _line(lock).stdout == "\n", "a link was read as a record"
    rec.unlink()
    for body in ["", "hunter2\n", "pid=abc\nstart=1\ncmd=x\n", f"pid={os.getpid()}\nstart=1\n"]:
        rec.write_text(body)
        assert _line(lock).stdout == "\n", repr(body)


def test_a_preplaced_link_at_the_record_is_replaced_not_followed(tmp_path: Path) -> None:
    lock = tmp_path / "noo-compose.lock"
    rec = Path(f"{lock}.holder")
    decoy = tmp_path / "decoy"
    decoy.write_text("untouched")
    rec.symlink_to(decoy)
    # The predictable temporary names a naive writer would use are links too.
    Path(f"{rec}.{os.getpid()}.tmp").symlink_to(decoy)
    r = _waiter(lock)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert decoy.read_text() == "untouched"
    assert rec.is_file() and not rec.is_symlink()
    assert rec.stat().st_mode & 0o777 == 0o600
    assert not [p for p in tmp_path.iterdir() if p.name.startswith("noo-compose.lock.holder.") and p.name.endswith(".tmp") and not p.is_symlink()]
