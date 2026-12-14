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
"""
from __future__ import annotations

from sqlalchemy import text

#: Arbitrary fixed key shared by every caller (ASCII "noo_ext").
EXTENSION_LOCK_KEY = 0x6E6F6F5F657874

_ALLOWED = frozenset({"vector", "pg_trgm"})


def extension_statements(*names: str) -> list[str]:
    """The statements to run, in order, inside one transaction."""
    bad = [n for n in names if n not in _ALLOWED]
    if bad:
        raise ValueError(f"unsupported extension(s): {bad}")
    return [f"SELECT pg_advisory_xact_lock({EXTENSION_LOCK_KEY})"] + [
        f"CREATE EXTENSION IF NOT EXISTS {n}" for n in names
    ]


def ensure_extensions(conn, *names: str) -> None:
    """Sync: run on a connection that is inside a transaction."""
    for stmt in extension_statements(*names):
        conn.execute(text(stmt))


async def aensure_extensions(conn, *names: str) -> None:
    """Async twin of :func:`ensure_extensions`."""
    for stmt in extension_statements(*names):
        await conn.execute(text(stmt))
