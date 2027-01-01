# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""A release records a full digest or nothing, and signs only full digests.

scripts/pushed-digest.sh reads the digest of a pushed image through
scripts/retry-registry.sh and fails on anything but `sha256:<64 hex>`.
scripts/check-stack-lock.sh holds every line of the assembled lock files to a
known kind before the `lock` job signs them.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DIGEST_SH = ROOT / "scripts/pushed-digest.sh"
CHECK_SH = ROOT / "scripts/check-stack-lock.sh"
WORKFLOWS = ROOT / ".github/workflows"
IMAGES = yaml.safe_load((WORKFLOWS / "images-release.yml").read_text())

D = "sha256:" + "a" * 64
SHA = "b" * 40
NOT_YET_SERVED = ("ERROR: failed to copy: httpReadSeeker: failed open: content at "
                  f"https://ghcr.io/v2/noomesh/sandbox/manifests/{D} not found")


def _fake_docker(tmp_path: Path, answers: list[tuple[int, str]]) -> dict:
    """A `docker` first on PATH that gives `answers` in turn, then the last one."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    count = tmp_path / "count"
    count.write_text("0")
    lines = ["#!/usr/bin/env bash", f'n=$(cat "{count}"); echo $((n + 1)) > "{count}"', 'case "$n" in']
    for i, (rc, out) in enumerate(answers):
        pattern = str(i) if i < len(answers) - 1 else "*"
        answer = tmp_path / f"answer{i}"
        answer.write_text(out + "\n" if out else "")
        lines.append(f'  {pattern}) cat "{answer}"; exit {rc} ;;')
    lines.append("esac")
    (bindir / "docker").write_text("\n".join(lines) + "\n")
    (bindir / "docker").chmod(0o755)
    return {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "RETRY_ATTEMPTS": "3", "RETRY_DELAY": "0"}


def _read(env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(DIGEST_SH), "ghcr.io/noomesh/sandbox:v1"],
                          env=env, capture_output=True, text=True)


@pytest.mark.parametrize("first", ["unknown blob", NOT_YET_SERVED])
def test_a_transient_registry_answer_is_retried_and_only_the_digest_is_printed(tmp_path, first):
    r = _read(_fake_docker(tmp_path, [(1, first), (0, f'"{D}"')]))
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == D + "\n"
    assert (tmp_path / "count").read_text().strip() == "2"


def test_a_read_that_always_fails_prints_no_digest(tmp_path):
    r = _read(_fake_docker(tmp_path, [(1, NOT_YET_SERVED)]))
    assert r.returncode != 0
    assert r.stdout == "", r.stdout
    assert (tmp_path / "count").read_text().strip() == "3"


@pytest.mark.parametrize("answer", ["", '""', "null", '"sha256:abc"', "sha256:" + "A" * 64, f'"{D}"\nsomething else'])
def test_an_empty_or_malformed_answer_fails(tmp_path, answer):
    r = _read(_fake_docker(tmp_path, [(0, answer)]))
    assert r.returncode != 0 and r.stdout == "", (answer, r.stdout)
    assert "no digest read for ghcr.io/noomesh/sandbox:v1" in r.stderr


def test_a_failed_read_that_printed_a_digest_still_fails(tmp_path):
    r = _read(_fake_docker(tmp_path, [(1, f'"{D}"')]))
    assert r.returncode != 0 and r.stdout == "", r.stdout


def test_the_image_record_step_writes_nothing_without_a_digest(tmp_path):
    step = next(s for s in IMAGES["jobs"]["images"]["steps"] if s.get("name") == "Record digest")
    env = _fake_docker(tmp_path, [(1, "ERROR: no such manifest")])
    env.update(REGISTRY="ghcr.io", OWNER="noomesh", TAG="v1", GITHUB_ENV=str(tmp_path / "github.env"))
    (tmp_path / "scripts").symlink_to(ROOT / "scripts")
    r = subprocess.run(["bash", "-c", step["run"].replace("${{ matrix.image }}", "sandbox")],
                       cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode != 0, r.stdout + r.stderr
    assert not (tmp_path / "digests" / "sandbox").exists()
    assert not (tmp_path / "github.env").exists()


# Steps that read a registry digest only to compare it or to pin a build input.
# A step that records what it pushed is not added here: it calls pushed-digest.sh.
READS_ONLY = {
    ("images-release.yml", "Resolve the console the gateway embeds"),
    ("infra-staged.yml", "Promote to :staged"),
    ("mirror-images.yml", "Refuse to move an existing mirror tag"),
    ("mirror-images.yml", "Verify the mirror digest equals the source digest"),
}
RECORDS = {
    ("images-release.yml", "Record deps-core digest"),
    ("images-release.yml", "Record deps-base digest"),
    ("images-release.yml", "Record digest"),
    ("infra-staged.yml", "Build + push ${{ matrix.image }}:${{ env.DATE_TAG }}"),
    ("publish-harrier.yml", "Build + push"),
}


def test_every_pushed_digest_is_read_by_the_script():
    bare, through = set(), set()
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job in (yaml.safe_load(path.read_text()).get("jobs") or {}).values():
            for step in job.get("steps") or []:
                run = str(step.get("run", ""))
                if "Manifest.Digest" in run:
                    bare.add((path.name, step.get("name")))
                if "scripts/pushed-digest.sh" in run:
                    through.add((path.name, step.get("name")))
    assert bare == READS_ONLY, f"read a pushed digest with scripts/pushed-digest.sh: {bare ^ READS_ONLY}"
    assert through == RECORDS, through ^ RECORDS


GOOD = [
    "# stack v1.2.3",
    "# mesh-migration-head 131_addon_caller_view",
    "# storage-subdirs noo-data,hf-cache/hub",
    f"# node-agent-sha256@v1.2.2 linux/amd64 {'c' * 64}",
    f"# harrier-gguf-sha256 {'d' * 64}",
    f"gateway@{D}",
    f"postgres-pgvector@{D}",
    f"retagged-from:stack-v1.2.3-rc.1@{SHA}",
    f"retagged-from:stack-v1.2.2@{SHA}",
    f"source:trellion@{SHA}",
    "staged-from:llamacpp@2026-11-20T03:17:00Z",
    f"staged-base:llamacpp=dhi.io/uv:0-debian13-dev={D};docker.io/library/alpine:3={D}",
]


def _check(tmp_path: Path, *lines: str) -> subprocess.CompletedProcess:
    lock = tmp_path / "stack.lock"
    lock.write_text("".join(line + "\n" for line in lines))
    return subprocess.run(["bash", str(CHECK_SH), str(lock)], capture_output=True, text=True)


def test_a_lock_of_every_known_kind_passes(tmp_path):
    r = _check(tmp_path, *GOOD)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("line", [
    "sandbox@",
    "sandbox@sha256:",
    "sandbox@sha256:" + "a" * 63,
    "sandbox@sha256:" + "a" * 65,
    f"sandbox@{D} ",
    "sandbox",
    "source:trellion@",
    "",
])
def test_a_line_without_a_digest_is_refused(tmp_path, line):
    r = _check(tmp_path, *GOOD, line)
    assert r.returncode != 0, repr(line)
    if line.startswith("sandbox"):
        assert "the line for 'sandbox'" in r.stdout, r.stdout


def test_an_empty_lock_is_refused(tmp_path):
    assert _check(tmp_path).returncode != 0


@pytest.mark.parametrize("row, signed", [(f"sandbox@{D}", True), ("sandbox@", False)])
@pytest.mark.parametrize("where", ["digests", "bases"])
def test_the_signing_step_signs_only_full_digests(tmp_path, where, row, signed):
    """The real "Assemble + sign" step, with a signing CLI that logs its calls."""
    step = next(s for s in IMAGES["jobs"]["lock"]["steps"] if str(s.get("name", "")).startswith("Assemble + sign"))
    (tmp_path / "scripts").symlink_to(ROOT / "scripts")
    for d in ("digests", "bases"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "gateway").write_text(f"gateway@{D}\n")
    (tmp_path / where / "sandbox").write_text(row + "\n")
    (tmp_path / "mesh-migration-head.txt").write_text("131_addon_caller_view\n")
    (tmp_path / "storage-dirs.txt").write_text("# storage-subdirs a\n# state-subdirs a\n")
    (tmp_path / "agent-shas.txt").write_text(
        f"# node-agent-sha256 linux/amd64 {'c' * 64}\n# node-agent-sha256 linux/arm64 {'c' * 64}\n")
    cli = tmp_path / "noo-x86_64-unknown-linux-gnu"
    cli.write_text(f'#!/bin/sh\necho "$@" >> "{tmp_path}/signed"\n')
    cli.chmod(0o755)
    env = {"PATH": os.environ["PATH"], "TAG": "v1.2.3", "NOO_RELEASE_SIGNING_SEED": "test"}
    r = subprocess.run(["bash", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True, text=True)
    if signed:
        assert r.returncode == 0, r.stdout + r.stderr
        assert "release-sign stack-v1.2.3.lock" in (tmp_path / "signed").read_text()
    else:
        assert r.returncode != 0 and "the line for 'sandbox'" in r.stdout, r.stdout + r.stderr
        assert not (tmp_path / "signed").exists(), "nothing is signed"
