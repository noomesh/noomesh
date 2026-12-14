#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

# Single-flight for every compose-mutating entry point.
#
# The 2026-07-31 fleet outage was two recreate paths interleaving: a second
# `noo stack start` issued before the first settled left the whole stack in
# `Created` with rename orphans (`<hex>_noo-<name>`) blocking recreation.
# The watcher's stack-rebuild already has its own single-flight
# (*.rebuild.running); this extends the same guarantee across ALL the
# launcher-family scripts AND the watcher's per-service compose calls, with
# one shared lock file.
#
# Usage (source, then call once before the first compose mutation):
#   source "$(dirname "$0")/lib-compose-lock.sh"
#   acquire_compose_lock || exit 1
#
# Blocking with a visible notice, not refusing: the operator's instinct in
# an incident is to re-run the command, and queueing that harmlessly is
# strictly better than either racing (the outage) or erroring (which invites
# a third, angrier attempt). The lock dies with the process (flock on an
# inherited fd), so no stale-lock cleanup is ever needed.

COMPOSE_LOCK_FILE="${COMPOSE_LOCK_FILE:-${TMPDIR:-/tmp}/noo-compose.lock}"
COMPOSE_LOCK_WAIT="${COMPOSE_LOCK_WAIT:-600}"

# Who holds the lock, from the record the holder wrote beside it: a sidecar
# file `<lock>.holder` (key=value lines: pid, start in unix seconds, cmd), never
# the lock file itself. The flock stays the only authority: a record whose pid
# is not running, or that sits beside a free lock, is ignored and replaced by
# the next taker. noo-hostd writes and reads the same format.
_compose_lock_record() { printf '%s.holder' "$COMPOSE_LOCK_FILE"; }

# 14 s / 3 min 20 s / 1 h 5 min
_compose_lock_span() {
    local s="$1"
    [ "$s" -ge 0 ] 2>/dev/null || s=0
    if [ "$s" -ge 3600 ]; then
        if [ $(( s % 3600 / 60 )) -eq 0 ]; then printf '%d h' $(( s / 3600 ))
        else printf '%d h %d min' $(( s / 3600 )) $(( s % 3600 / 60 )); fi
    elif [ "$s" -ge 60 ]; then
        if [ $(( s % 60 )) -eq 0 ]; then printf '%d min' $(( s / 60 ))
        else printf '%d min %d s' $(( s / 60 )) $(( s % 60 )); fi
    else
        printf '%d s' "$s"
    fi
}

# Write this process as the holder (atomically, 0600). Best effort: a record
# that cannot be written costs only the notice, never the lock.
_compose_lock_write_holder() {
    local rec tmp name
    rec="$(_compose_lock_record)"
    name="${0##*/}"; name="${name//[^[:print:]]/ }"
    # The lock lives in a shared directory: never write through a predictable
    # name. A fresh file (mktemp, O_EXCL) in the same directory, 0600, then a
    # rename over the record; a link already at the record path is replaced,
    # never followed.
    tmp="$(mktemp "$rec.XXXXXX" 2>/dev/null)" || return 0
    chmod 600 "$tmp" 2>/dev/null || { rm -f "$tmp"; return 0; }
    printf 'pid=%s\nstart=%s\ncmd=%s\n' "$$" "$(date +%s)" "$name" > "$tmp" 2>/dev/null || { rm -f "$tmp"; return 0; }
    if [ -d "$rec" ] && [ ! -L "$rec" ]; then rm -f "$tmp"; return 0; fi
    [ -L "$rec" ] && rm -f "$rec"
    mv -fT "$tmp" "$rec" 2>/dev/null || mv -f "$tmp" "$rec" 2>/dev/null || rm -f "$tmp" 2>/dev/null || true
    return 0
}

# Print "<cmd> (pid N, running T)" for the recorded holder; status 1 (and no
# output) when there is no readable record or its process is gone.
_compose_lock_holder_line() {
    local rec k v pid="" start="" cmd="" data
    rec="$(_compose_lock_record)"
    # A regular file only (never a link or a device), and only its first bytes.
    [ -f "$rec" ] && [ ! -L "$rec" ] || return 1
    data="$(head -c 512 -- "$rec" 2>/dev/null)" || return 1
    while IFS='=' read -r k v; do
        v="${v//[^[:print:]]/}"
        case "$k" in
            pid) [ -n "$pid" ] || pid="$v" ;;
            start) [ -n "$start" ] || start="$v" ;;
            cmd) [ -n "$cmd" ] || cmd="${v:0:64}" ;;
        esac
    done <<< "$data"
    case "$pid" in ''|*[!0-9]*|0) return 1 ;; esac
    [ "${#pid}" -le 10 ] || return 1
    case "$start" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#start}" -le 12 ] || return 1
    [ -n "$cmd" ] || return 1
    # Alive? ps answers for another user's process too (kill -0 would not).
    ps -p "$pid" >/dev/null 2>&1 || return 1
    printf '%s (pid %s, running %s)' "$cmd" "$pid" "$(_compose_lock_span $(( $(date +%s) - start )))"
}

# Name whoever holds the lock (finding #100: a stray compose child that
# survived a Ctrl+C held it invisibly, and "if you are CERTAIN nothing is
# running" is unanswerable when the holder is anonymous). Best-effort —
# fuser (psmisc) or lsof; silence when neither exists.
_compose_lock_holder() {
    local line
    if line="$(_compose_lock_holder_line)"; then
        echo "       lock holder: $line" >&2
        return 0
    fi
    local pids=""
    if command -v fuser >/dev/null 2>&1; then
        pids="$(fuser "$COMPOSE_LOCK_FILE" 2>/dev/null | tr -s ' ' '\n' | grep -E '^[0-9]+$' || true)"
    elif command -v lsof >/dev/null 2>&1; then
        pids="$(lsof -t "$COMPOSE_LOCK_FILE" 2>/dev/null || true)"
    fi
    [ -n "$pids" ] || return 0
    echo "       lock holder(s):" >&2
    local p
    for p in $pids; do
        ps -o pid=,etime=,cmd= -p "$p" 2>/dev/null | sed 's/^/         /' >&2 || true
    done
}

acquire_compose_lock() {
    # Opened READ-ONLY (flock needs no write access), after creating it if
    # absent. rc.1 rehearsal (2026-11-12): root's after-boot unit created the
    # file 0644, the owner's `>>` open was then refused, and its compose ran
    # UNLOCKED, which is the interleaving this lock exists to stop. Same path,
    # same inode, so an older reader/writer (hostd, scripts) still contends.
    [ -e "$COMPOSE_LOCK_FILE" ] || : >> "$COMPOSE_LOCK_FILE" 2>/dev/null || true
    exec 9<"$COMPOSE_LOCK_FILE" || {
        echo "WARN: cannot open compose lock $COMPOSE_LOCK_FILE — continuing UNLOCKED" >&2
        return 0
    }
    if flock -n 9; then
        _compose_lock_write_holder
        return 0
    fi
    echo "Another stack start/restart/rebuild is in progress — waiting for it" \
         "to finish (up to ${COMPOSE_LOCK_WAIT}s; Ctrl+C to give up)..."
    _compose_lock_holder
    if flock -w "$COMPOSE_LOCK_WAIT" 9; then
        _compose_lock_write_holder
        echo "Lock acquired — continuing."
        return 0
    fi
    echo "ERROR: gave up waiting for the compose lock after ${COMPOSE_LOCK_WAIT}s." >&2
    _compose_lock_holder
    echo "       A holder above that is a stray/leftover (e.g. an interrupted pull):" >&2
    echo "         kill <pid>   then retry — the lock frees the moment its holder dies." >&2
    echo "       No holder shown and nothing running?  rm -f $COMPOSE_LOCK_FILE  and retry." >&2
    return 1
}
