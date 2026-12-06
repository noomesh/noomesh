# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""The store absorb script takes the secrets store lock.

`noo` takes `secrets/.env.sops.lock` around every write of the store; the one
shell writer, scripts/noo-secrets-absorb-files.sh, must take the same lock
across its read-modify-write, or a key another writer adds in between is lost
to its rename. scripts/test-secrets-absorb-lock.sh holds the lock from another
process and requires the script to wait and give up with the store untouched,
and to run once the lock is free. It fails when the flock is removed.
"""

import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "noo-secrets-absorb-files.sh"
TEST = ROOT / "scripts" / "test-secrets-absorb-lock.sh"


def test_the_absorb_script_names_the_store_lock():
    body = SCRIPT.read_text()
    assert "flock -w" in body and ".lock" in body, "the absorb script must take the store lock"


@pytest.mark.skipif(shutil.which("flock") is None, reason="flock not installed")
def test_the_absorb_script_waits_for_the_store_lock():
    out = subprocess.run(["bash", str(TEST)], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0 and "PASS" in out.stdout, out.stdout + out.stderr
