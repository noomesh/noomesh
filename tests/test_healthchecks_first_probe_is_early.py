# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""A service something waits on gets its first health probe within seconds.

Docker runs a healthcheck's first probe one `interval` after the container
starts, unless a start period is set: inside the start period the probe runs
every `start_interval` (Docker Engine default 5 s, Engine 25.0 and later; the
product's floor is Engine 28). A 30 s interval with no start period means a
service that is ready in 2 s is "starting" for 30 s, and every
`depends_on: service_healthy` and every poll of the health state pays that.

This reads the composed services as written (base plus every add-on overlay)
and the gateway image's HEALTHCHECK, and requires the first probe within
FIRST_PROBE_MAX_SECS of start for:

* every service another service waits on with `condition: service_healthy`,
* the gateway, alertmanager and model-cache (the services the CLI and the
  stack start wait on whose image or compose probe once ran first at 30 s).

A new service with a long interval and no start period fails here.

Planted: delete `start_period` from the model-cache healthcheck, and
`test_named_services_probe_early` fails naming it.
"""

from __future__ import annotations

import re
from pathlib import Path

from tests._compose_projection import raw_services_union

ROOT = Path(__file__).resolve().parents[1]
FIRST_PROBE_MAX_SECS = 10
ENGINE_DEFAULT_START_INTERVAL = 5
NAMED = ("alertmanager", "model-cache")


def _secs(value: object) -> float:
    """Seconds in a compose/Dockerfile duration such as `30s`, `1m30s`, `500ms`."""
    if isinstance(value, (int, float)):
        return float(value)
    total = 0.0
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)(ms|s|m|h)", str(value)):
        total += float(num) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[unit]
    return total


def _first_probe(interval: object, start_period: object, start_interval: object) -> float:
    """Seconds from start to the first probe, as Docker schedules it."""
    if start_period is None or _secs(start_period) <= 0:
        return _secs(interval if interval is not None else "30s")
    if start_interval is None:
        return float(ENGINE_DEFAULT_START_INTERVAL)
    return _secs(start_interval)


def _compose_first_probe(svc: dict) -> float | None:
    hc = svc.get("healthcheck")
    if not isinstance(hc, dict) or hc.get("disable"):
        return None
    return _first_probe(hc.get("interval"), hc.get("start_period"), hc.get("start_interval"))


def _gateway_image_first_probe() -> float:
    text = (ROOT / "docker/Dockerfile.gateway-rust").read_text()
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    joined = re.sub(r"\\\n", " ", "\n".join(lines))
    (instr,) = re.findall(r"^HEALTHCHECK\b.*$", joined, re.M)

    def flag(name: str) -> str | None:
        m = re.search(rf"--{name}=(\S+)", instr)
        return m.group(1) if m else None

    return _first_probe(flag("interval"), flag("start-period"), flag("start-interval"))


def test_services_waited_on_with_service_healthy_probe_early() -> None:
    svcs = raw_services_union()
    waited: set[str] = set()
    for svc in svcs.values():
        dep = svc.get("depends_on")
        if isinstance(dep, dict):
            waited |= {k for k, v in dep.items() if isinstance(v, dict) and v.get("condition") == "service_healthy"}
    assert waited, "no service_healthy dependency found — vacuous"
    for name in sorted(waited):
        svc = svcs[name]
        first = _compose_first_probe(svc)
        if first is None:
            # No compose healthcheck: it is the image's, which this file reads
            # only for the gateway.
            assert name == "gateway", f"{name} is waited on with service_healthy but has no compose healthcheck"
            first = _gateway_image_first_probe()
        assert first <= FIRST_PROBE_MAX_SECS, (
            f"{name}: first health probe {first:g}s after start (> {FIRST_PROBE_MAX_SECS}s); "
            "set start_period (and start_interval) on its healthcheck"
        )


def test_named_services_probe_early() -> None:
    svcs = raw_services_union()
    for name in NAMED:
        first = _compose_first_probe(svcs[name])
        assert first is not None, f"{name} has no compose healthcheck"
        assert first <= FIRST_PROBE_MAX_SECS, (
            f"{name}: first health probe {first:g}s after start (> {FIRST_PROBE_MAX_SECS}s)"
        )


def test_gateway_image_probes_early() -> None:
    first = _gateway_image_first_probe()
    assert first <= FIRST_PROBE_MAX_SECS, (
        f"gateway image: first health probe {first:g}s after start (> {FIRST_PROBE_MAX_SECS}s); "
        "set --start-period and --start-interval on its HEALTHCHECK"
    )


def test_first_probe_arithmetic() -> None:
    assert _first_probe("30s", None, None) == 30
    assert _first_probe("30s", "30s", None) == ENGINE_DEFAULT_START_INTERVAL
    assert _first_probe("30s", "30s", "2s") == 2
    assert _first_probe("1m", "0s", "2s") == 60
