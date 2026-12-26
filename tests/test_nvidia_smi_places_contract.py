# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC
"""The launcher and the node agent look for `nvidia-smi` in the same places.

Both take `PATH` first, then a built-in list: scripts/lib-compose.sh
`_noo_nvidia_smi_path` and node-agent-go/internal/hardware/exec.go
`nvidiaSmiPlaces`. With two different lists, one of them would see a card the
other does not. docs/reference/env.md gives the list as the default of
`NOO_NVIDIA_SMI_PATHS`.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def one(pattern: str, path: str) -> str:
    found = re.findall(pattern, (ROOT / path).read_text(), re.M | re.S)
    assert len(found) == 1, f"{path}: {len(found)} matches, this guard is stale"
    return found[0]


def shell_places() -> list[str]:
    return one(r"^    for _nsp in \$\{NOO_NVIDIA_SMI_PATHS-([^}]*)\}; do$", "scripts/lib-compose.sh").split()


def go_places() -> list[str]:
    body = one(r"^var nvidiaSmiPlaces = \[\]string\{\n(.*?)^\}", "node-agent-go/internal/hardware/exec.go")
    return re.findall(r'^\s*"([^"]+)",', body, re.M)


def test_the_launcher_and_the_agent_have_the_same_places_in_the_same_order():
    places = shell_places()
    assert places and all(p.startswith("/") and p.endswith("/nvidia-smi") for p in places), places
    assert go_places() == places


def test_the_reference_names_the_same_default():
    assert one(r"^\| `NOO_NVIDIA_SMI_PATHS` \| `([^`]*)` \|", "docs/reference/env.md").split() == shell_places()
