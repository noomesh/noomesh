# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC
"""The gateway and noo-hostd agree on the words of `gpu-recover`.

The gateway (gateway-rust/src/gpu_recover.rs) asks for the operation, names the
services it can move and recognises "kept on CPU by the setting" in a reason.
noo-hostd (node-agent-go/internal/hostd/gpu_recover.go) writes those words. A
change on one side alone would make the gateway ask for ever, or never.
"""
import re
from pathlib import Path

from tests import _rust_src as rs

ROOT = Path(__file__).resolve().parent.parent
GO = (ROOT / "node-agent-go/internal/hostd/gpu_recover.go").read_text()
GO_OPS = (ROOT / "node-agent-go/internal/hostd/ops.go").read_text()
GO_SPOOL = (ROOT / "node-agent-go/internal/hostd/spool.go").read_text()
# Without comments and tests: a word only one of those says proves nothing.
RUST = rs.own_code((ROOT / "gateway-rust/src/gpu_recover.rs").read_text())
RUST_DAEMON = rs.own_code((ROOT / "gateway-rust/src/host_daemon.rs").read_text())


def go_const(name: str) -> str:
    m = re.search(rf'^\s*{name}\s*=\s*"([^"]*)"', GO, re.M)
    assert m, f"{name} is not a string constant of gpu_recover.go"
    return m[1]


def rust_const(name: str) -> str:
    m = re.search(rf'^const {name}: &str = "([^"]*)";', RUST, re.M)
    assert m, f"{name} is not a string constant of gpu_recover.rs"
    return m[1]


def test_the_operation_has_the_same_name():
    assert f'"{rust_const("OP")}"' in GO_OPS


def test_the_movable_services_are_the_ones_the_helper_restarts():
    m = re.search(r"^const MOVABLE: \[&str; 2\] = \[\"([^\"]+)\", EMBEDDER\];", RUST, re.M)
    assert m
    names = re.search(r"^var gpuRecoverServices = \[\]string\{(.*)\}", GO, re.M)
    assert names
    helper = {go_const(n.strip()) for n in names[1].split(",")}
    assert {m[1], rust_const("EMBEDDER")} == helper


def test_the_reason_for_a_chosen_cpu_is_recognised():
    marker = rust_const("BY_CHOICE")
    assert marker in go_const("gpuByChoice")
    others = [r for r in re.findall(r'GPUSkipped, (?:gpuExporter\+)?"([^"]*)"', GO)]
    assert others, "no other skip reason found: the pattern is stale"
    assert not [r for r in others if marker in r]


def test_the_reasons_for_a_recovery_that_changed_nothing_are_the_helpers():
    assert GO.count(rust_const("UNCHANGED")) >= 3
    assert f'"{rust_const("EARLIER_MOVE")}"' in GO


def go_fields(source: str, struct: str) -> set[str]:
    m = re.search(rf"^type {struct} struct \{{\n(.*?)^\}}", source, re.M | re.S)
    assert m, f"no struct {struct}"
    return set(re.findall(r'`json:"([^",]+)', m[1]))


def rust_fields(source: str, struct: str) -> set[str]:
    """The fields of every struct of that name: two functions can each have one."""
    bodies = re.findall(rf"struct {struct} \{{\n(.*?)^\s*\}}", source, re.M | re.S)
    assert bodies, f"no struct {struct}"
    fields = {f for body in bodies for f in re.findall(r"^\s*(?:pub )?(\w+): ", body, re.M)}
    assert fields, f"no field found in {struct}"
    return fields


def test_the_gateway_reads_fields_the_helper_writes():
    assert {"gpu_degraded", "gpu_recover_pending"} <= rust_fields(RUST_DAEMON, "Beat")
    for rust, struct, go, written in (
        (RUST_DAEMON, "Beat", GO_SPOOL, "Heartbeat"),
        (RUST_DAEMON, "GpuLine", GO, "GPUDegraded"),
        (RUST_DAEMON, "Pending", GO, "GPUPending"),
        (RUST, "Outcome", GO, "GPURecoverResult"),
        (RUST, "Moved", GO, "GPUServiceOutcome"),
    ):
        assert rust_fields(rust, struct) <= go_fields(go, written), struct
    # A result, or a command: the one struct reads both.
    both = go_fields(GO_SPOOL, "Result") | go_fields(GO_SPOOL, "Command")
    assert rust_fields(RUST, "SpoolFile") <= both


def test_the_outcomes_the_gateway_tells_apart_exist():
    outcomes = {go_const(n) for n in ("GPURecovered", "GPUFellBack", "GPUSkipped", "GPUBusy", "GPUFailed")}
    for word in ("recovered", "fell_back", "skipped", "busy", "failed"):
        assert word in outcomes
        assert f'"{word}"' in RUST
