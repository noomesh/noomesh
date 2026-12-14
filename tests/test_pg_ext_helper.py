# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""The extension helper takes its advisory lock before the create, in one transaction.

The DB-backed suite's workers share one database, so the extension cannot be
dropped to provoke a concurrent create; this pins the statement SHAPE through a
recording connection. The concurrent behaviour itself is not exercised here.
"""
import asyncio

import pytest

from . import _pg_ext as pe


class Recorder:
    def __init__(self):
        self.sql = []

    def execute(self, stmt):
        self.sql.append(str(stmt))


class ARecorder(Recorder):
    async def execute(self, stmt):
        self.sql.append(str(stmt))


EXPECT = [
    f"SELECT pg_advisory_xact_lock({pe.EXTENSION_LOCK_KEY})",
    "CREATE EXTENSION IF NOT EXISTS vector",
    "CREATE EXTENSION IF NOT EXISTS pg_trgm",
]


def test_lock_precedes_every_create_sync():
    r = Recorder()
    pe.ensure_extensions(r, "vector", "pg_trgm")
    assert r.sql == EXPECT


def test_lock_precedes_every_create_async():
    r = ARecorder()
    asyncio.run(pe.aensure_extensions(r, "vector", "pg_trgm"))
    assert r.sql == EXPECT


def test_the_lock_is_transaction_scoped_and_one_key():
    assert pe.extension_statements("vector")[0].startswith("SELECT pg_advisory_xact_lock(")
    assert "pg_advisory_lock(" not in " ".join(EXPECT)


def test_unknown_extension_is_refused():
    with pytest.raises(ValueError):
        pe.extension_statements("vector; DROP TABLE x")
