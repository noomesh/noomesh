# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""pytest-asyncio is configured so async tests RUN, not skip or no-op.

pytest-asyncio 1.x removed the ``event_loop`` fixture and warns until the
default fixture loop scope is set. The suite relies on ``asyncio_mode = auto``
(hundreds of bare ``async def test_...`` with no marker). If a plugin release
ever stopped treating those as async tests, the failure mode must be loud: this
file fails, instead of the async half of the suite quietly doing nothing.

The proof that async tests run is one test: it starts its own pytest session
with the repo's configuration and reads what the async bodies wrote, so it
holds whatever the worker split, order or selection of the outer run.
"""

from __future__ import annotations

import asyncio
import inspect
import os
import subprocess
import sys
from pathlib import Path

import pytest
import pytest_asyncio

_PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"

# Bare `async def`, and a plain `@pytest.fixture` that is async: both work only
# if the configured mode hands them to the plugin. Each body writes its marker
# after an await.
_INNER = """\
import asyncio
from pathlib import Path

import pytest

HERE = Path(__file__).parent


@pytest.fixture
async def value():
    await asyncio.sleep(0)
    return "from-the-fixture"


async def test_bare():
    await asyncio.sleep(0)
    (HERE / "bare.marker").write_text("ran")


async def test_fixture(value):
    await asyncio.sleep(0)
    (HERE / "fixture.marker").write_text(value)
"""


def test_the_plugin_is_loaded_in_auto_mode_with_a_declared_loop_scope(pytestconfig) -> None:
    assert pytestconfig.pluginmanager.hasplugin("asyncio")
    assert int(pytest_asyncio.__version__.split(".")[0]) >= 1
    assert pytestconfig.getini("asyncio_mode") == "auto"
    assert pytestconfig.getini("asyncio_default_fixture_loop_scope") == "function"


async def test_a_bare_async_test_runs_on_a_running_loop() -> None:
    loop = asyncio.get_running_loop()
    await asyncio.sleep(0)
    assert loop.is_running()


@pytest_asyncio.fixture
async def _async_fixture() -> str:
    # An async fixture shares the test's loop at function scope.
    return f"loop-{id(asyncio.get_running_loop())}"


async def test_an_async_fixture_shares_the_tests_loop(_async_fixture) -> None:
    assert _async_fixture == f"loop-{id(asyncio.get_running_loop())}"


def test_every_collected_coroutine_test_is_handled_by_the_plugin(request) -> None:
    """Auto mode marks every coroutine test; an unmarked one would not be awaited."""
    items = request.session.items
    coroutines = [
        i for i in items
        if isinstance(getattr(i, "obj", None), type(lambda: 0)) and inspect.iscoroutinefunction(i.obj)
    ]
    assert coroutines, "no coroutine tests were collected at all"
    unmarked = [i.nodeid for i in coroutines if i.get_closest_marker("asyncio") is None]
    assert not unmarked, f"coroutine tests the asyncio plugin does not own: {unmarked[:5]}"


def test_async_test_bodies_really_execute(tmp_path) -> None:
    """Run two async tests under the repo's configuration and read their markers."""
    inner = tmp_path / "test_inner_async.py"
    inner.write_text(_INNER)
    # The outer run's extra options (coverage, -n, -k) are not the inner run's.
    env = {k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}
    proc = subprocess.run(
        [
            sys.executable, "-m", "pytest", str(inner), "-q",
            "-c", str(_PYPROJECT), "--rootdir", str(tmp_path),
            "-p", "no:cacheprovider",
        ],
        capture_output=True, text=True, cwd=tmp_path, env=env, timeout=120,
    )
    output = proc.stdout[-4000:] + proc.stderr[-2000:]
    markers = {p.name: p.read_text() for p in tmp_path.glob("*.marker")}
    assert markers == {"bare.marker": "ran", "fixture.marker": "from-the-fixture"}, output
    assert proc.returncode == 0, output
