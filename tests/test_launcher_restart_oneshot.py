# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""The after-restart check counts a completed one-shot service as done.

`restart_not_running` (scripts/lib-restart.sh) prints the named services that
are not up. A one-shot on config/oneshot-services.txt is up when it exited 0;
one that exited otherwise is printed with its code. Any other service that
stopped is printed whatever its code and its restart policy.

A fake `docker` on PATH answers from one file per service holding a line
`<status> <exit code> <restart policy>` per container; no file means no
container, and `docker inspect` fails for one whose status is `unreadable`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_launcher_held_container import FAKE_SOPS, private_rundir

ROOT = Path(__file__).resolve().parent.parent
SVC, ROUTES = "noo-rhaddon", "noo-rhaddon-routes"
UP = "running 0 unless-stopped"

FAKE_DOCKER = r"""#!/bin/bash
args="$*"
last="${@: -1}"
case "$args" in
  "compose version") echo "Docker Compose version v2.30.0" ;;
  *"config --services"*) echo noo-rhaddon; echo noo-rhaddon-routes ;;
  *"config --format json"*) echo '{"services":{}}' ;;
  *" ps -q --status running "*) grep -qs '^running ' "$STATE/$last" && echo "cid-$last" ;;
  *" ps -aq "*) [ -f "$STATE/$last" ] && awk -v s="$last" '{ print "cid-" s ":" NR }' "$STATE/$last" ;;
  "inspect -f "*)
    svc="${last#cid-}"; svc="${svc%:*}"
    [ -f "$STATE/$svc" ] || exit 1
    read -r status code policy <<< "$(sed -n "${last##*:}p" "$STATE/$svc")"
    [ "$status" != unreadable ] || exit 1
    s='{{.State.Status}}' c='{{.State.ExitCode}}' p='{{.HostConfig.RestartPolicy.Name}}'
    out=${3//$s/$status}
    out=${out//$c/$code}
    echo "${out//$p/$policy}" ;;
esac
exit 0
"""


def _scratch(tmp: Path, states: dict[str, str], listed: str | None) -> tuple[Path, dict[str, str]]:
    """A scratch install with the real scripts, and the environment to run them
    in. `listed` None: the install has no one-shot list."""
    work, bindir, state = tmp / "w", tmp / "bin", tmp / "state"
    bindir.mkdir()
    state.mkdir()
    for svc, line in states.items():
        (state / svc).write_text(line + "\n")
    shutil.copytree(ROOT / "scripts", work / "scripts")
    for f in ROOT.glob("docker-compose*.yml"):
        shutil.copy(f, work / f.name)
    (work / "config").mkdir()
    if listed is not None:
        (work / "config" / "oneshot-services.txt").write_text(f"# <service>  <what it does>\n{listed}")
    for name, body in {"docker": FAKE_DOCKER, "sops": FAKE_SOPS,
                       "noo": "#!/bin/sh\ncat >/dev/null 2>&1 || true\nexit 0\n",
                       "ss": "#!/bin/sh\nexit 1\n"}.items():
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    (work / "noomesh.yaml").write_text("compose_env: {}\n")
    (work / "secrets").mkdir()
    (work / "secrets" / "env.sops").write_text("x\n")
    (tmp / "data").mkdir()
    (work / ".env").write_text(f"NOO_DATA_ROOT={tmp / 'data'}\nNOO_BIND_MODE=local\nNOO_SECRETS_BACKEND=sops\n")
    return work, {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "NOO_NVIDIA_SMI_PATHS": "",
        "HOME": str(tmp),
        "STATE": str(state),
        "NOO_CLI_BIN": str(bindir / "noo"),
        "NOO_SECRET_RUNDIR": private_rundir(),
    }


def _not_running(tmp: Path, states: dict[str, str], *names: str, listed: str | None = "") -> list[str]:
    work, env = _scratch(tmp, states, listed)
    script = ("set -eu\n. scripts/lib-ui.sh\n. scripts/lib-stuck-container.sh\n. scripts/lib-restart.sh\n"
              'restart_not_running -f x.yml -- "$@"\n')
    r = subprocess.run(["bash", "-c", script, "t", *names], cwd=work, env=env,
                       capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, (r.stdout, r.stderr)
    return r.stdout.splitlines()


LISTED = f"{ROUTES}  copies its route manifest into a volume and exits\n"


@pytest.mark.parametrize("state,listed,want", [
    ("exited 0 unless-stopped", LISTED, []),
    ("exited 0 no", "", [ROUTES]),
    ("exited 3 unless-stopped", LISTED, [f"{ROUTES} (exited 3)"]),
    ("exited 3 no", "", [ROUTES]),
    ("restarting 0 no", LISTED, [ROUTES]),
    ("created 0 no", LISTED, [ROUTES]),
    (None, LISTED, [ROUTES]),
    ("exited 0 no\nexited 0 no", LISTED, []),
    ("exited 0 no\nexited 3 no", LISTED, [f"{ROUTES} (exited 3)"]),
    ("exited 0 no\ncreated 0 no", LISTED, [ROUTES]),
    ("exited 0 no", None, [ROUTES]),
    ("unreadable 0 no", LISTED, [ROUTES]),
], ids=["listed-0", "unlisted-policy-no-0", "listed-3", "unlisted-policy-no-3", "restarting", "created", "no-container",
        "two-0-0", "two-0-3", "two-0-created", "no-list-file", "inspect-fails"])
def test_a_one_shot_is_done_only_when_listed_and_exited_0(
        tmp_path: Path, state: str | None, listed: str | None, want: list[str]) -> None:
    states = {} if state is None else {ROUTES: state}
    assert _not_running(tmp_path, states, ROUTES, listed=listed) == want


@pytest.mark.parametrize("line,want", [
    (f"  \t{ROUTES}\t copies its manifest  \n", []),
    (f"{ROUTES}  # copies its manifest\n", []),
    (f"{ROUTES}\r\n", []),
    (f"  # {ROUTES}  copies its manifest\n", [ROUTES]),
    (f"{ROUTES}-b  copies another manifest\n", [ROUTES]),
], ids=["surrounding-whitespace", "text-after-the-name", "crlf", "comment-line", "longer-name"])
def test_a_list_line_names_the_service_in_its_first_word(tmp_path: Path, line: str, want: list[str]) -> None:
    """The format noo-cli/src/oneshots.rs `parse` reads."""
    assert _not_running(tmp_path, {ROUTES: "exited 0 no"}, ROUTES, listed=line) == want


def test_a_long_running_service_that_exited_0_is_reported(tmp_path: Path) -> None:
    assert _not_running(tmp_path, {SVC: "exited 0 unless-stopped"}, SVC, listed=LISTED) == [SVC]


def test_a_mix_reports_only_what_is_not_up(tmp_path: Path) -> None:
    states = {"gateway": UP, ROUTES: "exited 0 no", "noo-rhaddon-seed": "exited 3 no", SVC: "exited 0 unless-stopped"}
    listed = LISTED + "noo-rhaddon-seed  fills a volume and exits\n"
    got = _not_running(tmp_path, states, "gateway", ROUTES, "noo-rhaddon-seed", SVC, listed=listed)
    assert got == ["noo-rhaddon-seed (exited 3)", SVC]


@pytest.mark.parametrize("code", [0, 3])
def test_the_launcher_reports_a_named_one_shot_by_its_exit_code(tmp_path: Path, code: int) -> None:
    work, env = _scratch(tmp_path, {SVC: UP, ROUTES: f"exited {code} no"}, LISTED)
    r = subprocess.run(["bash", "scripts/noomesh-restart.sh", SVC, ROUTES], cwd=work, env=env,
                       capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL)
    out = r.stdout + r.stderr
    if code == 0:
        assert r.returncode == 0 and "Services restarted" in out, out
        assert "not running after the restart" not in out, out
    else:
        assert r.returncode == 1 and "Services restarted" not in out, out
        assert f"not running after the restart: {ROUTES} (exited 3)" in out, out
