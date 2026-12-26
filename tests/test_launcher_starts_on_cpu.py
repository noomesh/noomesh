# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""A start without a usable GPU runs the embedder on CPU and leaves the GPU
exporter out; what runs without the GPU is recorded.

* The base compose file gives ollama-embed NVIDIA_VISIBLE_DEVICES=void (no GPU,
  even where nvidia is Docker's default runtime); docker-compose.gpu-embed.yml
  gives it `all` and the device request.
* When the driver lost its card the launchers keep nvidia-exporter out of the
  `up` and out of the record of active services. NOO_COMPOSE_GPU=0 puts the
  embedder on CPU and leaves an exporter whose card answers alone.
* `.noo-gpu-degraded` (scripts/lib-compose.sh, compose_record_gpu) holds one
  "<service> <reason> <unix time>" line per service. With NOO_COMPOSE_GPU=0 the
  embedder is on CPU by choice and is not recorded; the others are.
* nvidia-smi is found beside PATH too, and an embedder on CPU because it is
  nowhere is said when Docker has the NVIDIA runtime.

The end-to-end tests run the REAL launchers in a scratch install against the
fake `docker` of tests/fake_docker_held.py. Nothing real is touched.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

import pytest
import yaml

from tests.test_launcher_held_container import Install
from tests.test_launcher_nvidia_smi_bounded import SMI_LOST, SMI_OK

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
RECORD = ".noo-gpu-degraded"
SERVICES = ["gateway", "postgres", "redis", "loki", "stunnel-ollama-embed", "ollama-embed", "nvidia-exporter", "node-agent"]
STALE = "ollama-embed lost 1700000000\nnvidia-exporter lost 1700000000\n"
VISIBLE = "NVIDIA_VISIBLE_DEVICES"
NOT_RECORDED = f"! could not update {RECORD}: the services running without the GPU are not recorded"


def _install(tmp_path: Path, smi: str | None, *, held: bool = False) -> Install:
    """A host with the NVIDIA container runtime, and `smi` as its nvidia-smi."""
    ins = Install(tmp_path, held=held, services=SERVICES)
    if smi is not None:
        f = ins.bin / "nvidia-smi"
        f.write_text("#!/bin/bash\n" + smi + "\n")
        f.chmod(0o755)
    return ins


def _run(ins: Install, script="noomesh-start.sh", *args, **env):
    p, calls, _ = ins.run(script, *args, env={"FAKE_RUNTIMES": '{"nvidia":{},"runc":{}}', "NOO_DEFAULT_PROFILE": "standalone", **env})
    return p, p.stdout + p.stderr, calls


def _ups(calls):
    return [c for c in calls if c.startswith("compose ") and " up " in f"{c} "]


def _restarted(calls) -> list[str]:
    """Every service the `compose restart` calls name, in order."""
    return [s for c in calls if c.startswith("compose ") and " restart " in f"{c} " for s in c.split(" restart ")[1].split()]


def _edit(ins: Install, service: str, **fields):
    st = ins.state()
    have = [c for c in st["containers"] if c["service"] == service]
    if not have:
        have = [{"id": f"x-{service}", "name": f"noo-{service}", "service": service, "project": "noomesh", "status": "running"}]
        st["containers"] += have
    have[0].update(fields)
    ins.state_path.write_text(json.dumps(st))
    return ins


def _status(ins: Install, service: str) -> str:
    return next(c["status"] for c in ins.state()["containers"] if c["service"] == service)


def _env_of(files, service: str) -> dict:
    """The service's environment over `files`, merged as compose does: by name."""
    env: dict = {}
    for f in files:
        body = ((yaml.safe_load(Path(f).read_text()) or {}).get("services") or {}).get(service) or {}
        e = body.get("environment") or {}
        env.update(e if isinstance(e, dict) else dict(x.split("=", 1) for x in e if "=" in x))
    return env


def _started_env(ins: Install, up: str, service: str) -> dict:
    return _env_of([ins.work / f for f in re.findall(r"-f (\S+)", up)], service)


def _record(ins: Install):
    f = ins.work / RECORD
    return [ln.split(" ") for ln in f.read_text().splitlines()] if f.exists() else None


def _active(ins: Install):
    return (ins.work / ".noo-stack-services").read_text().splitlines()


# ── the compose files ──

def test_the_embedder_asks_for_a_gpu_only_with_the_overlay():
    base, overlay = ROOT / "docker-compose.cluster.yml", ROOT / "docker-compose.gpu-embed.yml"
    assert _env_of([base], "ollama-embed")[VISIBLE] == "void"
    merged = _env_of([base, overlay], "ollama-embed")
    assert merged[VISIBLE] == "all"
    assert merged["OLLAMA_HOST"] == "127.0.0.1", "the overlay adds to the base environment"
    svc = yaml.safe_load(base.read_text())["services"]["ollama-embed"]
    assert "deploy" not in svc and "runtime" not in svc and "gpus" not in svc, svc


# ── a whole start ──

def test_a_lost_gpu_starts_the_embedder_on_cpu_without_the_exporter(tmp_path):
    ins = _install(tmp_path, SMI_LOST)
    before = int(time.time())
    p, out, calls = _run(ins)
    assert p.returncode == 0, out
    (up,) = _ups(calls)
    assert _started_env(ins, up, "ollama-embed")[VISIBLE] == "void", up
    assert "--scale nvidia-exporter=0" in up, up
    assert "nvidia-exporter" not in _active(ins) and "ollama-embed" in _active(ins)
    services = {c["service"] for c in ins.state()["containers"]}
    assert "ollama-embed" in services and "nvidia-exporter" not in services, services
    rec = _record(ins)
    assert [r[:2] for r in rec] == [["ollama-embed", "lost"], ["nvidia-exporter", "lost"]], rec
    assert all(len(r) == 3 and before <= int(r[2]) <= time.time() for r in rec), rec
    assert (ins.work / RECORD).stat().st_mode & 0o777 == 0o644
    assert not list(ins.work.glob(RECORD + ".tmp.*")), "written to a temp file and moved"
    assert "the embedder starts on CPU and the GPU exporter is left out" in out, out


@pytest.mark.parametrize("smi,exporter", [(SMI_LOST, False), (SMI_OK, True), (None, True)], ids=["card-lost", "card-answers", "no-nvidia-smi"])
def test_a_persons_choice_of_cpu_is_for_the_embedder_and_is_not_recorded(tmp_path, smi, exporter):
    ins = _install(tmp_path, smi)
    (ins.work / RECORD).write_text(STALE)
    p, out, calls = _run(ins, NOO_COMPOSE_GPU="0", **({} if exporter else {"FAKE_GPU_BAD": "nvidia-exporter"}))
    assert p.returncode == 0, out
    (up,) = _ups(calls)
    assert _started_env(ins, up, "ollama-embed")[VISIBLE] == "void", up
    assert ("--scale nvidia-exporter=0" not in up) == exporter == ("nvidia-exporter" in _active(ins)), up
    assert ("skipping noo-nvidia-exporter" in out) != exporter, out
    want = None if exporter else [["nvidia-exporter", "lost", "1700000000"]]
    assert _record(ins) == want, "the choice is the embedder's; the card's state is the exporter's"


@pytest.mark.parametrize("script,args", [
    ("noomesh-start.sh", ()), ("noomesh-restart.sh", ("--force",)), ("noomesh-rebuild.sh", ("loki",)),
], ids=["start", "restart", "rebuild"])
def test_compose_env_keeps_the_choice_for_every_launcher(tmp_path, script, args):
    ins = _install(tmp_path, None)
    (ins.work / "noomesh.yaml").write_text("compose_env:\n  NOO_COMPOSE_GPU: 1\n")
    (ins.bin / "noo").unlink()  # the launcher reads the file itself
    env = {"NOO_CLI_BIN": str(tmp_path / "no-cli")}
    p, out, calls = _rebuild(ins, *args, **env) if "rebuild" in script else _run(ins, script, *args, **env)
    assert p.returncode == 0, out
    assert _started_env(ins, _ups(calls)[-1], "ollama-embed")[VISIBLE] == "all", out


def test_the_embedder_is_named_when_another_profile_brings_it(tmp_path):
    ins = _install(tmp_path, SMI_LOST)
    for script, args in (("noomesh-start.sh", ()), ("noomesh-restart.sh", ("--force",))):
        p, out, _ = _run(ins, script, *args, NOO_DEFAULT_PROFILE="edge")
        assert p.returncode == 0, out
        assert "the embedder starts on CPU and the GPU exporter is left out" in out, (script, out)


def test_without_nvidia_smi_the_embedder_on_cpu_is_said(tmp_path):
    ins = _install(tmp_path, None)
    p, out, calls = _run(ins)
    assert p.returncode == 0, out
    assert _started_env(ins, _ups(calls)[0], "ollama-embed")[VISIBLE] == "void"
    (line,) = [ln for ln in out.splitlines() if "nvidia-smi was not found" in ln]
    assert "Docker has the NVIDIA runtime" in line and "runs on CPU" in line and "NOO_COMPOSE_GPU=1" in line, line
    for env in ({"FAKE_RUNTIMES": '{"runc":{}}'}, {"NOO_COMPOSE_GPU": "0"}, {"NOO_COMPOSE_GPU": "1"}):
        p, out, _ = _run(ins, **env)
        assert p.returncode == 0 and "nvidia-smi was not found" not in out, (env, out)
    p, out, _ = _run(ins, "noomesh-start.sh", "loki")
    assert p.returncode == 0 and "nvidia-smi was not found" not in out, out


@pytest.mark.parametrize("name", ["noomesh-start.sh", "noomesh-restart.sh", "noomesh-rebuild.sh"])
def test_the_notice_waits_for_docker_no_longer_than_its_bound(tmp_path, name):
    ins = _install(tmp_path, None)
    libs = [ln for ln in (SCRIPTS / name).read_text().splitlines() if re.match(r'(\.|source) .*/lib-(compose|stuck-container)\.sh"', ln)]
    assert any("stuck-container" in ln for ln in libs), libs
    dirs = f'SCRIPT_DIR={SCRIPTS}; _LIBDIR={SCRIPTS}; '
    t0 = time.time()
    r = subprocess.run(["/bin/bash", "-c", dirs + "\n".join(libs) + "\ncompose_gpu_notice -f x; echo DONE", str(SCRIPTS / name)],
                       capture_output=True, text=True, cwd=ins.work, timeout=50,
                       env={"PATH": f"{ins.bin}:{os.environ['PATH']}", "HOME": str(tmp_path), "NOO_NVIDIA_SMI_PATHS": "",
                            "FAKE_STATE": str(ins.state_path), "FAKE_LOG": str(ins.log), "FAKE_INFO_HANGS": "1",
                            "NOO_DOCKER_PROBE_SECS": "1"})
    assert r.stdout == "DONE\n" and time.time() - t0 < 30, r  # the fake sleeps 60 s on it
    assert any(c.startswith("info ") for c in ins.log.read_text().splitlines()), "it asked"


def test_nvidia_smi_beside_path_is_used(tmp_path):
    ins = _install(tmp_path, None)
    smi = tmp_path / "wsl" / "nvidia-smi"
    smi.parent.mkdir()
    smi.write_text("#!/bin/bash\n" + SMI_OK + "\n")
    (tmp_path / "dir" / "nvidia-smi").mkdir(parents=True)
    paths = f"{tmp_path}/none/nvidia-smi {tmp_path}/dir/nvidia-smi {smi}"
    smi.chmod(0o755)
    p, out, calls = _run(ins, NOO_NVIDIA_SMI_PATHS=paths)
    assert p.returncode == 0, out
    assert _started_env(ins, _ups(calls)[0], "ollama-embed")[VISIBLE] == "all", out


def test_the_launcher_looks_where_the_node_agent_looks():
    lib = (SCRIPTS / "lib-compose.sh").read_text()
    here = re.search(r"\$\{NOO_NVIDIA_SMI_PATHS-([^}]*)\}", lib).group(1).split()
    agent = re.findall(r'"(/[^"]*/nvidia-smi)"', (ROOT / "node-agent-go/internal/hardware/exec.go").read_text())
    assert here == list(dict.fromkeys(agent)) and "/usr/lib/wsl/lib/nvidia-smi" in here, (here, agent)


def test_a_lost_card_without_the_nvidia_runtime_records_the_embedder_alone(tmp_path):
    ins = _install(tmp_path, SMI_LOST)
    p, out, calls = _run(ins, FAKE_RUNTIMES='{"runc":{}}')
    assert p.returncode == 0 and "--scale nvidia-exporter=0" in _ups(calls)[0], out
    assert [r[:2] for r in _record(ins)] == [["ollama-embed", "lost"]], out


@pytest.mark.parametrize("services_listed", [True, False], ids=["services-listed", "listing-fails"])
def test_a_start_whose_gpu_does_not_answer_records_the_hold(tmp_path, services_listed):
    ins = _install(tmp_path, SMI_OK)
    p, out, _ = _run(ins, FAKE_GPU_BAD="ollama-embed", **({} if services_listed else {"FAKE_NO_SERVICES": "1"}))
    assert "ollama-embed) is held: the GPU did not answer" in out, out
    if services_listed:
        assert p.returncode == 75 and _status(ins, "gateway") == "running", out
    assert [r[:2] for r in _record(ins)] == [["ollama-embed", "held"]], out


def test_a_whole_start_drops_what_the_stack_no_longer_runs(tmp_path):
    ins = _install(tmp_path, SMI_OK)
    (ins.work / RECORD).write_text("vllm held 1700000000\n" + STALE)
    p, out, _ = _run(ins)
    assert p.returncode == 0 and _record(ins) is None, out


def test_a_gpu_that_answers_is_used_and_clears_the_record(tmp_path):
    ins = _install(tmp_path, SMI_OK)
    (ins.work / RECORD).write_text(STALE)
    p, out, calls = _run(ins)
    assert p.returncode == 0, out
    (up,) = _ups(calls)
    assert "docker-compose.gpu-embed.yml" in up, up
    assert _started_env(ins, up, "ollama-embed")[VISIBLE] == "all", up
    assert "nvidia-exporter=0" not in up and "nvidia-exporter" in _active(ins), up
    assert _record(ins) is None


def test_a_start_that_does_not_come_up_clears_nothing(tmp_path):
    ins = _install(tmp_path, SMI_OK)
    (ins.work / RECORD).write_text(STALE)
    p, out, _ = _run(ins, FAKE_UP_RC="1")
    assert p.returncode == 1, out
    assert (ins.work / RECORD).read_text() == STALE


def test_a_record_that_cannot_be_written_does_not_stop_the_start(tmp_path):
    ins = _install(tmp_path, SMI_LOST)
    (ins.work / RECORD).mkdir()
    p, out, _ = _run(ins)
    assert p.returncode == 0, out
    assert out.count(NOT_RECORDED) == 1, out
    assert list((ins.work / RECORD).iterdir()) == [], "nothing is moved into a directory of that name"


def test_an_embedder_docker_does_not_answer_for_is_not_recorded_as_lost(tmp_path):
    ins = _install(tmp_path, SMI_LOST, held=True)
    p, out, _ = _run(ins)
    assert p.returncode == 75, out
    assert [r[0] for r in _record(ins)] == ["nvidia-exporter"], out


@pytest.mark.parametrize("env", [{}, {"NOO_COMPOSE_GPU": "0"}], ids=["card-answers", "by-choice"])
def test_a_service_the_start_left_out_keeps_its_line(tmp_path, env):
    ins = _install(tmp_path, SMI_OK, held=True)
    (ins.work / RECORD).write_text(STALE)
    p, out, _ = _run(ins, **env)
    assert p.returncode == 75, out
    assert (ins.work / RECORD).read_text() == "ollama-embed lost 1700000000\n", out


# ── named starts and restarts ──

def test_a_named_start_changes_only_its_own_line(tmp_path):
    ins = _install(tmp_path, SMI_LOST)
    p, out, _ = _run(ins, "noomesh-start.sh", "loki")
    assert p.returncode == 0 and _record(ins) is None, out
    p, out, _ = _run(ins, "noomesh-start.sh", "ollama-embed")
    assert p.returncode == 0 and [r[:2] for r in _record(ins)] == [["ollama-embed", "lost"]], out
    (ins.work / RECORD).write_text(STALE)
    (ins.bin / "nvidia-smi").write_text("#!/bin/bash\n" + SMI_OK + "\n")
    p, out, _ = _run(ins, "noomesh-restart.sh", "--force", "ollama-embed")
    assert p.returncode == 0, out
    assert (ins.work / RECORD).read_text() == "nvidia-exporter lost 1700000000\n"


@pytest.mark.parametrize("env,smi,recorded", [({}, SMI_LOST, True), ({"NOO_COMPOSE_GPU": "0"}, SMI_OK, False)], ids=["lost", "by-choice"])
def test_a_forced_restart_decides_as_a_start_does(tmp_path, env, smi, recorded):
    ins = _install(tmp_path, smi)
    p, out, calls = _run(ins, "noomesh-restart.sh", "--force", **env)
    assert p.returncode == 0, out
    (up,) = _ups(calls)
    assert ("--scale nvidia-exporter=0" in up) == recorded, "only a lost card leaves the exporter out"
    assert _started_env(ins, up, "ollama-embed")[VISIBLE] == "void", up
    assert (_record(ins) is not None) == recorded, _record(ins)


def test_a_plain_restart_without_the_gpu_recreates_the_embedder_on_cpu(tmp_path):
    ins = _edit(_install(tmp_path, SMI_LOST), "nvidia-exporter")
    p, out, calls = _run(ins, "noomesh-restart.sh")
    assert p.returncode == 0, out
    (up,) = _ups(calls)
    assert up.endswith("--no-deps --force-recreate stunnel-ollama-embed ollama-embed"), up
    named = _restarted(calls)
    assert "gateway" in named and len(named) == len(set(named)), named
    assert not {"ollama-embed", "stunnel-ollama-embed", "nvidia-exporter"} & set(named), "once each, and no exporter"
    assert [r[:2] for r in _record(ins)] == [["ollama-embed", "lost"], ["nvidia-exporter", "lost"]]


@pytest.mark.parametrize("env", [{}, {"NOO_COMPOSE_GPU": "0"}], ids=["lost", "by-choice"])
def test_an_embedder_already_on_cpu_is_restarted_not_recreated(tmp_path, env):
    ins = _edit(_install(tmp_path, SMI_LOST), "ollama-embed", visible="void")
    for args in ((), ("ollama-embed",)):
        ins.log.unlink(missing_ok=True)
        p, out, calls = _run(ins, "noomesh-restart.sh", *args, **env)
        assert p.returncode == 0 and _ups(calls) == [], out
        assert _restarted(calls).count("ollama-embed") == 1, calls
        assert ([r[0] for r in _record(ins) or []] == ["ollama-embed"]) == (not env), _record(ins)


def test_a_plain_restart_by_choice_says_and_records_the_exporter_a_lost_card_keeps_out(tmp_path):
    ins = _edit(_edit(_install(tmp_path, SMI_LOST), "nvidia-exporter"), "ollama-embed", visible="void")
    (ins.work / RECORD).write_text(STALE)
    p, out, calls = _run(ins, "noomesh-restart.sh", NOO_COMPOSE_GPU="0")
    assert p.returncode == 0 and "nvidia-exporter" not in _restarted(calls), out
    assert out.count("(the GPU cannot be read — skipping noo-nvidia-exporter)") == 1, out
    assert _record(ins) == [["nvidia-exporter", "lost", "1700000000"]], "the embedder is on CPU by choice"


def test_an_embedder_that_cannot_be_inspected_is_recreated_on_cpu(tmp_path):
    ins = _edit(_install(tmp_path, SMI_LOST), "ollama-embed", visible="void")
    p, out, calls = _run(ins, "noomesh-restart.sh", "ollama-embed", FAKE_ENV_UNREADABLE="ollama-embed")
    assert p.returncode == 0, out
    assert _ups(calls)[0].endswith("--force-recreate ollama-embed") and _restarted(calls) == [], calls


def test_a_plain_restart_asks_nothing_about_an_embedder_docker_does_not_answer_for(tmp_path):
    ins = _install(tmp_path, SMI_LOST, held=True)
    (ins.work / RECORD).write_text("ollama-embed held 1700000000\n")
    t0 = time.time()
    p, out, calls = _run(ins, "noomesh-restart.sh")
    assert p.returncode == 75 and time.time() - t0 < 55, out  # the fake sleeps 60 s on it
    assert _ups(calls) == [] and "ollama-embed" not in _restarted(calls), calls
    assert (ins.work / RECORD).read_text() == "ollama-embed held 1700000000\n"


def test_a_restart_by_choice_keeps_the_exporter(tmp_path):
    ins = _edit(_install(tmp_path, SMI_OK), "nvidia-exporter")
    p, out, calls = _run(ins, "noomesh-restart.sh", NOO_COMPOSE_GPU="0")
    assert p.returncode == 0 and "nvidia-exporter" in _restarted(calls), out
    assert _ups(calls)[0].endswith("--force-recreate stunnel-ollama-embed ollama-embed") and _record(ins) is None, out


@pytest.mark.parametrize("args,recreated,restarted", [
    (("ollama-embed",), "ollama-embed", []),
    (("gateway", "ollama-embed"), "ollama-embed", ["gateway"]),
    (("stunnel-ollama-embed", "loki"), "stunnel-ollama-embed ollama-embed", ["loki"]),
], ids=["alone", "with-the-gateway", "its-door"])
def test_a_named_restart_recreates_the_embedder_and_nothing_else(tmp_path, args, recreated, restarted):
    ins = _install(tmp_path, SMI_LOST)
    p, out, calls = _run(ins, "noomesh-restart.sh", *args)
    assert p.returncode == 0, out
    (up,) = _ups(calls)
    assert up.endswith(f"--force-recreate {recreated}"), up
    assert _restarted(calls) == restarted, calls
    assert [r[:2] for r in _record(ins)] == [["ollama-embed", "lost"]]


@pytest.mark.parametrize("args", [(), ("gateway", "ollama-embed")], ids=["whole", "named"])
def test_an_embedder_that_cannot_be_recreated_does_not_stop_the_other_restarts(tmp_path, args):
    ins = _install(tmp_path, SMI_LOST)
    p, out, calls = _run(ins, "noomesh-restart.sh", *args, FAKE_UP_FAILS="ollama-embed")
    assert p.returncode == 1, out
    who = "ollama-embed" if args else "stunnel-ollama-embed and ollama-embed"
    assert f"{who} could not be recreated on CPU" in out and "Services restarted" not in out, out
    assert "gateway" in _restarted(calls) and "ollama-embed" not in _restarted(calls), calls
    assert _record(ins) is None, "it does not run on CPU either"


@pytest.mark.parametrize("args", [(), ("gateway", "stunnel-ollama-embed", "ollama-embed")], ids=["whole", "named"])
def test_a_recreate_stopped_before_the_up_names_the_door_as_well(tmp_path, args):
    ins = _install(tmp_path, SMI_LOST)
    f = ins.work / "scripts" / "lib-restart.sh"
    f.write_text(f.read_text() + '\nrestart_require_lock() { echo "no lock" >&2; return 1; }\n')
    p, out, calls = _run(ins, "noomesh-restart.sh", *args)
    assert p.returncode == 1 and _ups(calls) == [], out
    assert "stunnel-ollama-embed and ollama-embed could not be recreated on CPU" in out, out
    assert "gateway" in _restarted(calls), calls
    assert not {"stunnel-ollama-embed", "ollama-embed"} & set(_restarted(calls)), calls


@pytest.mark.parametrize("args", [(), ("gateway",)], ids=["whole", "named"])
@pytest.mark.parametrize("status,left", [
    (None, STALE), ("running", "ollama-embed lost 1700000000\n"),
], ids=["no-exporter", "exporter-runs"])
def test_a_plain_restart_with_a_gpu_clears_the_exporter_that_runs(tmp_path, args, status, left):
    """The embedder keeps its line: a plain restart keeps its CPU container."""
    ins = _install(tmp_path, SMI_OK)
    if status:
        _edit(ins, "nvidia-exporter", status=status)
    (ins.work / RECORD).write_text(STALE)
    p, out, calls = _run(ins, "noomesh-restart.sh", *args)
    assert p.returncode == 0 and _ups(calls) == [], out
    assert (ins.work / RECORD).read_text() == left, out


def test_an_exporter_line_stays_while_the_card_is_lost_or_it_does_not_run(tmp_path):
    line = "nvidia-exporter lost 1700000000\n"
    for d, smi, status in (("a", SMI_LOST, "running"), ("b", SMI_OK, "exited")):
        (tmp_path / d).mkdir()
        ins = _edit(_install(tmp_path / d, smi), "nvidia-exporter", status=status)
        (ins.work / RECORD).write_text(line)
        p, out, _ = _run(ins, "noomesh-restart.sh", "gateway")
        assert p.returncode == 0 and (ins.work / RECORD).read_text() == line, (d, out)


@pytest.mark.parametrize("args", [(), ("ollama-embed",)], ids=["whole", "named"])
def test_a_held_service_that_runs_after_a_plain_restart_loses_its_line(tmp_path, args):
    ins = _edit(_install(tmp_path, SMI_OK), "ollama-embed", status="created")
    (ins.work / RECORD).write_text("ollama-embed held 1700000000\nvllm held 1700000000\n")
    p, out, _ = _run(ins, "noomesh-restart.sh", *args)
    assert p.returncode == 0, out
    assert (ins.work / RECORD).read_text() == "vllm held 1700000000\n", "vllm does not run"


# ── a rebuild ──

def _rebuild(ins: Install, *services, **env):
    """The real noomesh-rebuild.sh, nothing built (the services are pulled
    ones). Its exit step trims container logs under Docker's own directory:
    in this copy it looks in an empty one."""
    f = ins.work / "scripts" / "noomesh-rebuild.sh"
    src = f.read_text()
    if "/var/lib/docker/containers" in src:
        (ins.tmp / "no-logs").mkdir()
        f.write_text(src.replace("/var/lib/docker/containers", str(ins.tmp / "no-logs")))
    assert "/var/lib/docker" not in f.read_text()
    return _run(ins, "noomesh-rebuild.sh", "--no-pull", "--profile", "standalone", *services, **env)


def test_a_rebuild_without_the_gpu_starts_as_a_start_does(tmp_path):
    ins = _install(tmp_path, SMI_LOST)
    p, out, calls = _rebuild(ins, "loki", "nvidia-exporter", FAKE_GPU_BAD="nvidia-exporter ollama-embed")
    assert p.returncode == 0, out
    named, blanket = _ups(calls)
    assert named.endswith("--force-recreate loki"), named
    assert "--scale nvidia-exporter=0" in blanket and _started_env(ins, blanket, "ollama-embed")[VISIBLE] == "void", blanket
    assert "the embedder starts on CPU and the GPU exporter is left out" in out, out
    assert [r[:2] for r in _record(ins)] == [["ollama-embed", "lost"], ["nvidia-exporter", "lost"]]


def test_a_rebuild_records_the_exporter_only_where_docker_could_run_it(tmp_path):
    ins = _install(tmp_path, SMI_LOST)
    p, out, calls = _rebuild(ins, "loki", FAKE_RUNTIMES='{"runc":{}}')
    assert p.returncode == 0 and "--scale nvidia-exporter=0" in _ups(calls)[-1], out
    assert [r[0] for r in _record(ins)] == ["ollama-embed"], out


def test_a_rebuild_that_does_not_come_up_still_records_the_lost_gpu(tmp_path):
    ins = _install(tmp_path, SMI_LOST)
    p, out, _ = _rebuild(ins, "loki", FAKE_UP_RC="3")
    assert p.returncode == 3, out
    assert [r[0] for r in _record(ins)] == ["ollama-embed", "nvidia-exporter"], out


def test_a_rebuild_by_choice_keeps_the_exporter(tmp_path):
    ins = _install(tmp_path, SMI_OK)
    p, out, calls = _rebuild(ins, "loki", NOO_COMPOSE_GPU="0")
    assert p.returncode == 0 and "nvidia-exporter=0" not in _ups(calls)[-1] and _record(ins) is None, out


# ── the record alone ──

def _rec(tmp_path: Path, state: str, call: str, old: str | None = None, held: str = "", env: str = ""):
    """compose_record_gpu DIR <call>, with the card in `state` and `held` held."""
    f = tmp_path / RECORD
    if old is not None:
        f.write_text(old)
    r = subprocess.run(
        ["/bin/bash", "-c", f'set -eE; umask 077; {env} . {SCRIPTS}/lib-compose.sh; _NOO_GPU_STATE={state}; '
                            f'NOO_GPU_HELD_SERVICES="{held}"; compose_record_gpu {tmp_path} {call}; echo DONE'],
        capture_output=True, text=True, cwd=tmp_path, timeout=30)
    assert r.returncode == 0 and r.stdout == "DONE\n", r
    return [ln.split(" ") for ln in f.read_text().splitlines()] if f.is_file() else None, r.stderr


def test_a_held_service_is_recorded_and_the_others_cleared_when_the_gpu_answers(tmp_path):
    rec, _ = _rec(tmp_path, "ok", 'all 75 "gateway ollama-embed"', STALE, held="ollama-embed")
    assert [r[:2] for r in rec] == [["ollama-embed", "held"]] and rec[0][2] != "1700000000", rec
    assert (tmp_path / RECORD).stat().st_mode & 0o777 == 0o644


def test_the_same_reason_keeps_its_first_time(tmp_path):
    rec, _ = _rec(tmp_path, "lost", 'all 0 "ollama-embed nvidia-exporter"', "ollama-embed lost 1700000000\n")
    assert rec[0] == ["ollama-embed", "lost", "1700000000"] and rec[1][2] != "1700000000", rec


@pytest.mark.parametrize("state", ["ok", "busy", "none"])
def test_an_up_that_succeeds_clears_what_it_started(tmp_path, state):
    old = "ollama-embed held 1700000000\nollama held 1700000000\nnot a line\n"
    rec, _ = _rec(tmp_path, state, 'named 0 "gateway ollama-embed"', old)
    assert rec == [["ollama", "held", "1700000000"]], "a named run touches only its own"
    rec, _ = _rec(tmp_path, state, 'all 1 "gateway ollama-embed"', old)
    assert [r[0] for r in rec] == ["ollama-embed", "ollama"], "one that failed clears nothing"
    rec, _ = _rec(tmp_path, state, 'all 0 ""', old)
    assert [r[0] for r in rec] == ["ollama-embed", "ollama"], "nor one that could not list its services"
    rec, _ = _rec(tmp_path, state, 'all 0 "gateway ollama-embed"', old)
    assert rec is None, "a whole run also drops a service it no longer has"


@pytest.mark.parametrize("state", ["ok", "busy", "none", "lost"])
def test_a_service_left_out_keeps_its_line(tmp_path, state):
    rec, _ = _rec(tmp_path, state, 'all 75 "gateway"', "ollama held 1700000000\nvllm held 1700000000\n",
                  env="NOO_ISOLATED_SERVICES=ollama; NOO_EXCLUDED_SERVICES=worker;")
    assert rec == [["ollama", "held", "1700000000"]], rec


def test_a_persons_choice_of_cpu_exempts_the_embedder_alone(tmp_path):
    rec, _ = _rec(tmp_path, "lost", 'all 75 "ollama ollama-embed nvidia-exporter"', held="ollama ollama-embed", env="NOO_COMPOSE_GPU=0;")
    assert [r[:2] for r in rec] == [["nvidia-exporter", "lost"], ["ollama", "held"]], rec


def test_an_install_directory_that_cannot_be_written_is_said_and_never_fails(tmp_path):
    ro = tmp_path / "ro"
    ro.mkdir()
    (ro / RECORD).write_text(STALE)
    ro.chmod(0o555)
    if os.geteuid() == 0:  # root writes there anyway: a directory in the way instead
        (ro / RECORD).unlink()
        (ro / RECORD).mkdir()
    try:
        r = subprocess.run(["/bin/bash", "-c", f". {SCRIPTS}/lib-compose.sh; set -eE; _NOO_GPU_STATE=lost; "
                                               f'compose_record_gpu {ro} all 0 "ollama-embed"; echo DONE'],
                           capture_output=True, text=True, cwd=tmp_path, timeout=30)
        assert r.returncode == 0 and r.stdout == "DONE\n", r
        assert NOT_RECORDED in r.stderr.splitlines(), r
        assert (ro / RECORD).is_dir() or (ro / RECORD).read_text() == STALE
    finally:
        ro.chmod(0o755)


def test_unless_on_gpu_leaves_an_embedder_that_runs_with_the_gpu(tmp_path):
    ins = _install(tmp_path, SMI_OK)
    args = ("--force", "--unless-on-gpu", "ollama-embed")

    def ups(**env):
        p, out, calls = _run(ins, "noomesh-restart.sh", *args, NOO_COMPOSE_GPU="0", **env)
        n = len([c for c in calls if " up " in c])
        ins.log.unlink()
        return p.returncode, n, out

    assert ups()[:2] == (0, 0), "made for the GPU, and running"
    rc, n, out = ups(FAKE_ENV_UNREADABLE="ollama-embed")
    assert (rc, n) == (1, 0) and "Docker did not answer about ollama-embed" in out, out
    st = ins.state()
    next(c for c in st["containers"] if c["service"] == "ollama-embed")["status"] = "exited"
    ins.state_path.write_text(json.dumps(st))
    assert ups()[:2] == (0, 1), "not running: created on CPU"
    assert next(c for c in ins.state()["containers"] if c["service"] == "ollama-embed")["visible"] == "void"


@pytest.mark.parametrize("args", [("ollama-embed",), ("--force",), ("--force", "gateway"), ("--force", "ollama-embed", "gateway")])
def test_unless_on_gpu_is_refused_for_anything_else(tmp_path, args):
    p, out, calls = _run(_install(tmp_path, SMI_OK), "noomesh-restart.sh", "--unless-on-gpu", *args)
    assert p.returncode == 2 and "--force --unless-on-gpu ollama-embed" in p.stderr, out
    assert not [c for c in calls if re.search(r" (up|restart|stop|rm) ", c)], calls
