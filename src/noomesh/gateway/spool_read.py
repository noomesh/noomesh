# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""Reading a result that noo-hostd put in the host command spool.

Others write in that directory too, for their requests, so a name there does
not say who wrote the file. A result is read only when

* it is a regular file, opened without following a link, in a spool that is not
  a link itself;
* it belongs to an account that noo-hostd runs as: the owner of the spool, root,
  or the owner of ``noomesh.yaml`` when that is not this process's own account,
  which writes requests and no results;
* it has one name and neither its group nor everyone can write it;
* it is at most ``MAX_BYTES`` long, is JSON, and names the request it answers.

The gateway (``gateway-rust/src/spool_read.rs``) has the same rule. Standard
library only.
"""
from __future__ import annotations

import errno
import json
import os
import stat
from typing import Any

# The most one of these files may hold.
MAX_BYTES = 16 << 20


class Refused(Exception):
    """A file is there and is not read; the text names it and the reason."""


def read_result(spool: str, name: str, *, config: str | os.PathLike[str] | None = None, max_bytes: int = MAX_BYTES) -> Any:
    """noo-hostd's result of the request ``name``. ``config`` is the
    ``noomesh.yaml`` in use. Raises ``FileNotFoundError`` when there is none and
    :class:`Refused` when the file there is not one to read."""
    file = f"{name}.result.json"
    path = os.path.join(spool, file)
    try:
        raw = _read(spool, file, config, max_bytes)
    except FileNotFoundError:
        raise
    except OSError as e:
        why = "is a link, which is not followed" if e.errno == errno.ELOOP else f"cannot be read: {e.strerror}"
        raise Refused(f"{path} {why}") from e
    except ValueError as e:
        raise Refused(f"{path} {e}") from e
    try:
        result = json.loads(raw)
    except ValueError as e:
        raise Refused(f"{path} is not JSON: {e}") from e
    # One without a name is from a helper of an earlier release.
    if isinstance(result, dict) and result.get("request", name) != name:
        raise Refused(f"{path} is the result of another request")
    return result


def _read(spool: str, file: str, config: str | os.PathLike[str] | None, max_bytes: int) -> bytes:
    """The content of ``file``; ``ValueError`` completes "<path> …"."""
    folder = os.open(spool, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        # O_NONBLOCK so that a pipe cannot hang the open.
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("is not a regular file")
            why = judge(st.st_uid, st.st_nlink, st.st_mode, writers(os.fstat(folder).st_uid, _owner(config), os.geteuid()))
            if why:
                raise ValueError(why)
            with os.fdopen(fd, "rb", closefd=False) as fh:
                # One byte more than the limit, so that a longer file is seen as one.
                raw = fh.read(max_bytes + 1)
        finally:
            os.close(fd)
    finally:
        os.close(folder)
    if len(raw) > max_bytes:
        raise ValueError(f"is larger than {max_bytes} bytes")
    return raw


def _owner(config: str | os.PathLike[str] | None) -> int | None:
    try:
        return os.stat(config).st_uid if config else None
    except OSError:
        return None


def writers(spool_owner: int, config_owner: int | None, me: int) -> set[int]:
    """The accounts whose files are read from a spool."""
    own = set() if config_owner in (None, me) else {config_owner}
    return {spool_owner, 0} | own


def judge(uid: int, links: int, mode: int, allowed: set[int]) -> str | None:
    """The rule for an open regular file: why it is not read, or ``None``."""
    if uid not in allowed:
        return f"belongs to uid {uid}, which is not the owner of the spool or of noomesh.yaml, or root"
    if links != 1:
        return f"has {links} names"
    if mode & 0o022:
        return f"can be written by other accounts than its owner (mode {mode & 0o7777:04o})"
    return None
