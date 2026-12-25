# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""scripts/docs-check.py `check_forbidden`: a page links a generated MCP
manifest and writes no tool count beside it."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _errors(tmp_path: Path, text: str) -> list[str]:
    spec = importlib.util.spec_from_file_location("docs_check", ROOT / "scripts/docs-check.py")
    dc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dc)
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/p.md").write_text(text, encoding="utf-8")
    dc.REPO, dc.DOCS = tmp_path, tmp_path / "docs"
    errors: list[str] = []
    dc.check_forbidden(errors)
    return errors


@pytest.mark.parametrize("line", [
    "the manifest (`gateway-rust/mcp-tools-local.json`, 7 tools, plus any add-on's)",
    "embeds `gateway-rust/mcp-tools.json` (7 tools)",
    "[`mcp-tools.json`](../gateway-rust/mcp-tools.json) (7 tools)",
])
def test_a_count_beside_a_manifest_is_refused(tmp_path, line):
    errors = _errors(tmp_path, line + "\n")
    assert len(errors) == 1 and errors[0].startswith("docs/p.md:1:") and "tool count" in errors[0]


def test_a_manifest_link_without_a_count_passes(tmp_path):
    assert _errors(tmp_path, "see [`mcp-tools.json`](../gateway-rust/mcp-tools.json) plus the seven task tools\n") == []
