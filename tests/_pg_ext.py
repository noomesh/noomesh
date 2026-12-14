# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""Create Postgres extensions from tests without colliding across xdist workers.

``CREATE EXTENSION IF NOT EXISTS`` checks for the extension and then inserts
into ``pg_extension``; two sessions that both pass the check at the same instant
make one of them fail on ``pg_extension_name_index``. The test lane's workers
share ONE database (``NOO_KB_AUDIENCE_TEST_DSN``), so every worker that sets up
a private schema runs that statement against the same database.

Taking a transaction-scoped advisory lock with a fixed key in the SAME
transaction, before the create, makes concurrent callers queue; the lock goes
away at commit/rollback. It must run inside a real transaction: on an
AUTOCOMMIT connection each statement is its own transaction and the lock would
be released before the create runs.

Where the objects land matters as much as when. ``CREATE EXTENSION`` with no
``WITH SCHEMA`` installs into the FIRST schema of the caller's search_path, and
the fixtures that call this helper put a private, per-test schema first
(``-csearch_path=<private>,public``). The extension then lives inside that one
test's schema: its teardown (``DROP SCHEMA ... CASCADE``) removes the extension,
and a second worker that sees "already exists" and skips the create has no way to
resolve ``vector`` from its own search_path. The helper therefore always installs
into the fixed shared schema ``public`` (which every such search_path ends with
and no teardown drops), and moves an extension that is already installed
somewhere else into it, all under the same lock.
"""
from __future__ import annotations

from sqlalchemy import text

#: Arbitrary fixed key shared by every caller (ASCII "noo_ext").
EXTENSION_LOCK_KEY = 0x6E6F6F5F657874

#: The one schema the extensions live in; every caller's search_path includes it.
EXTENSION_SCHEMA = "public"

_ALLOWED = frozenset({"vector", "pg_trgm"})

_WHERE = (
    "SELECT n.nspname, e.extrelocatable FROM pg_extension e "
    "JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = :name"
)


def _check_names(names: tuple[str, ...]) -> None:
    bad = [n for n in names if n not in _ALLOWED]
    if bad:
        raise ValueError(f"unsupported extension(s): {bad}")


def lock_statement() -> str:
    return f"SELECT pg_advisory_xact_lock({EXTENSION_LOCK_KEY})"


def create_statement(name: str) -> str:
    _check_names((name,))
    return f"CREATE EXTENSION IF NOT EXISTS {name} WITH SCHEMA {EXTENSION_SCHEMA}"


def where_statement() -> str:
    return _WHERE


def move_statement(name: str) -> str:
    _check_names((name,))
    return f"ALTER EXTENSION {name} SET SCHEMA {EXTENSION_SCHEMA}"


def extension_statements(*names: str) -> list[str]:
    """The lock, then one create per name (the schema check and move follow each)."""
    _check_names(names)
    return [lock_statement()] + [create_statement(n) for n in names]


def _needs_move(name: str, row) -> bool:
    """True when ``name`` is installed outside the shared schema and can be moved."""
    if row is None:
        raise RuntimeError(f"extension {name} is not installed after CREATE EXTENSION")
    schema, relocatable = row[0], row[1]
    if schema == EXTENSION_SCHEMA:
        return False
    if not relocatable:
        raise RuntimeError(f"extension {name} is installed in {schema!r} and is not relocatable")
    return True


def ensure_extensions(conn, *names: str) -> None:
    """Sync: run on a connection that is inside a transaction."""
    _check_names(names)
    conn.execute(text(lock_statement()))
    for n in names:
        conn.execute(text(create_statement(n)))
        row = conn.execute(text(where_statement()), {"name": n}).first()
        if _needs_move(n, row):
            conn.execute(text(move_statement(n)))


async def aensure_extensions(conn, *names: str) -> None:
    """Async twin of :func:`ensure_extensions`."""
    _check_names(names)
    await conn.execute(text(lock_statement()))
    for n in names:
        await conn.execute(text(create_statement(n)))
        row = (await conn.execute(text(where_statement()), {"name": n})).first()
        if _needs_move(n, row):
            await conn.execute(text(move_statement(n)))
