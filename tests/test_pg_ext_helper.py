# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""The extension helper takes its advisory lock first, creates in the shared schema, and moves a stray one.

The DB-backed suite's workers share one database, so the extension cannot be
dropped to provoke a concurrent create; this pins the statement SHAPE (lock, create WITH SCHEMA public, schema check, move only when needed) through a
recording connection. The concurrent behaviour itself is not exercised here.
"""
import asyncio

import pytest

from . import _pg_ext as pe


class Recorder:
    """Records each statement; ``rows`` maps an extension name to the (schema, relocatable)
    row the catalogue query would return (default: already in public)."""

    def __init__(self, rows=None):
        self.sql = []
        self.rows = rows or {}

    def _run(self, stmt, params):
        self.sql.append(str(stmt))
        if params and "name" in params:
            return Result(self.rows.get(params["name"], ("public", True)))
        return Result(None)

    def execute(self, stmt, params=None):
        return self._run(stmt, params)


class ARecorder(Recorder):
    async def execute(self, stmt, params=None):
        return self._run(stmt, params)


class Result:
    def __init__(self, row):
        self.row = row

    def first(self):
        return self.row


LOCK = f"SELECT pg_advisory_xact_lock({pe.EXTENSION_LOCK_KEY})"
CHECK = pe.where_statement()


def _create(n):
    return f"CREATE EXTENSION IF NOT EXISTS {n} WITH SCHEMA public"


EXPECT = [LOCK, _create("vector"), CHECK, _create("pg_trgm"), CHECK]


def test_lock_precedes_every_create_sync():
    r = Recorder()
    pe.ensure_extensions(r, "vector", "pg_trgm")
    assert r.sql == EXPECT


def test_lock_precedes_every_create_async():
    r = ARecorder()
    asyncio.run(pe.aensure_extensions(r, "vector", "pg_trgm"))
    assert r.sql == EXPECT


def test_the_create_names_the_shared_schema():
    assert pe.extension_statements("vector") == [LOCK, _create("vector")]
    assert pe.EXTENSION_SCHEMA == "public"


def test_the_check_reads_the_catalogue_by_name():
    assert "FROM pg_extension" in CHECK and "extnamespace" in CHECK and "extrelocatable" in CHECK
    assert "e.extname = :name" in CHECK


def test_an_extension_elsewhere_is_moved_after_the_create_under_the_same_lock():
    r = Recorder({"vector": ("walks1b_x", True)})
    pe.ensure_extensions(r, "vector")
    assert r.sql == [LOCK, _create("vector"), CHECK, "ALTER EXTENSION vector SET SCHEMA public"]


def test_an_extension_elsewhere_is_moved_async():
    r = ARecorder({"pg_trgm": ("other", True)})
    asyncio.run(pe.aensure_extensions(r, "pg_trgm"))
    assert r.sql[-1] == "ALTER EXTENSION pg_trgm SET SCHEMA public"
    assert r.sql[0] == LOCK


def test_nothing_is_moved_when_it_is_already_in_public():
    r = Recorder()
    pe.ensure_extensions(r, "vector")
    assert not any(s.startswith("ALTER EXTENSION") for s in r.sql)


def test_a_non_relocatable_extension_elsewhere_is_refused_not_ignored():
    r = Recorder({"vector": ("other", False)})
    with pytest.raises(RuntimeError, match="not relocatable"):
        pe.ensure_extensions(r, "vector")
    assert not any(s.startswith("ALTER EXTENSION") for s in r.sql)


def test_the_lock_is_transaction_scoped_and_one_key():
    assert pe.extension_statements("vector")[0].startswith("SELECT pg_advisory_xact_lock(")
    assert "pg_advisory_lock(" not in " ".join(EXPECT)


def test_unknown_extension_is_refused():
    with pytest.raises(ValueError):
        pe.extension_statements("vector; DROP TABLE x")
    with pytest.raises(ValueError):
        pe.ensure_extensions(Recorder(), "vector; DROP TABLE x")
