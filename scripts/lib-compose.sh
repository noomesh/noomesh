#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

# lib-compose.sh — the ONE answer to "which compose files make up this install".
#
# an earlier change. Eight scripts used to build COMPOSE_FILES by hand from
# literals — cluster-init, host-watcher, clean, logs, rebuild, start, restart,
# stop — and no two agreed. start.sh composed the GPU overlay; restart never
# did, so `restart --force` recreated ollama-embed without its GPU
# reservation. restart put the dist overlay before the evolve overlay;
# start put it after. stop/clean/logs never composed the evolve overlay at
# all, so `down --remove-orphans` removed noo-evolve as an ORPHAN of its own
# stack. A hand-mirrored copy of a decision is a copy that drifts (#247 said
# this about profiles; this is the same sentence about files).
#
# Contract:
#   compose_file_list [root]   one path per line, in merge order
#   compose_file_args [root]   the same as "-f a -f b …", for unquoted expansion
#
# Merge order is load-bearing and is start.sh's historical order:
#   1. docker-compose.cluster.yml         the base — the minimal install
#   2. docker-compose.gpu-embed.yml       when present AND a GPU is visible
#                                         (NOO_COMPOSE_GPU=1|0 overrides the
#                                         probe: docs/reference/env.md)
#   3. docker-compose.override.yml        when present
#   4. every enabled add-on overlay       addon_compose_overlay_args (lib-addons)
#   5. the dist overlay                   LAST, so pinned image refs win —
#                                         only when the caller resolved dist
#                                         mode (DIST_MODE=1 + DIST_COMPOSE_FILE,
#                                         from lib-dist's apply_dist_mode)
#
# This file decides the LIST. It does not decide dist mode (lib-dist does) or
# which add-ons are on (lib-addons does); it composes their answers.
[ -n "${_NOO_LIB_COMPOSE_LOADED:-}" ] && return 0
_NOO_LIB_COMPOSE_LOADED=1

_lib_compose_dir="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
# When sourced (not executed) $0 is the caller; find ourselves by BASH_SOURCE
# where bash provides it, else fall back to the caller's scripts/ dir.
if [ -n "${BASH_SOURCE:-}" ]; then
    _lib_compose_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
[ -n "${_NOO_LIB_ADDONS_LOADED:-}" ] || . "$_lib_compose_dir/lib-addons.sh"
[ -n "${_NOO_LIB_DIST_LOADED:-}" ]   || . "$_lib_compose_dir/lib-dist.sh"

# Where nvidia-smi is: PATH, else the places the node agent looks in
# (node-agent-go/internal/hardware/exec.go resolveNvidiaSmi). A launcher run
# by a service has the distribution's PATH, which on WSL2 lacks the one
# directory the Windows driver puts it in. NOO_NVIDIA_SMI_PATHS replaces the
# list (space-separated; empty = PATH only; docs/reference/env.md). Fails when
# it is nowhere.
_noo_nvidia_smi_path() {
    command -v nvidia-smi 2>/dev/null && return 0
    for _nsp in ${NOO_NVIDIA_SMI_PATHS-/usr/lib/wsl/lib/nvidia-smi /usr/bin/nvidia-smi /usr/local/bin/nvidia-smi /opt/nvidia/bin/nvidia-smi}; do
        if [ -f "$_nsp" ] && [ -x "$_nsp" ]; then printf '%s\n' "$_nsp"; return 0; fi
    done
    return 1
}

# nvidia-smi with a deadline that HOLDS. On a WSL2 node whose GPU a Windows
# program is using, one nvidia-smi call blocked 11 minutes, stuck
# uninterruptibly in the dxg driver; `timeout 5 nvidia-smi` itself returned
# only after 665 s, because GNU timeout waits for its child after signalling
# it. So the deadline lives here, and nothing waits on the probe:
#   _noo_nvidia_smi_bounded <secs> [--] args...    (the deadline is required, no
#   default: every production caller passes 5)
# The probe runs in the BACKGROUND in a subshell cut off from our stdin,
# stdout and stderr (a caller inside $(...) must not be held open by a stuck
# child) and from fd 9 (the compose lock, lib-compose-lock.sh, which a stuck
# child would keep), writing its output to a file and its exit status to
# another. We poll for the status file. Finished: print the output, return nvidia-smi's own
# status. Past the deadline: send TERM then KILL (it may not die; fine), do
# NOT wait, do not read a pipe the child holds, remove the temp dir (the child
# may keep the unlinked files) and return 124 = "stuck". POSIX sh.
#
# Callers run under `set -e`, and a failing nvidia-smi is an answer, not an
# error: every command here that may fail has its status taken with `||`. The
# background subshell inherits -e too, and must live to write the status file
# or a failure in 10 ms would read as "no answer" at the deadline. Under
# `set -e` take the status as `rc=0; _noo_nvidia_smi_bounded ... || rc=$?`.
_noo_nvidia_smi_bounded() {
    case "${1:-}" in
        ''|*[!0-9]*) echo "_noo_nvidia_smi_bounded: the first argument is the deadline in seconds" >&2; return 2 ;;
    esac
    _nsb_secs="$1"; shift
    [ "${1:-}" = "--" ] && shift
    _nsb_dir="$(mktemp -d "${TMPDIR:-/tmp}/noo-smi.XXXXXX" 2>/dev/null)" || return 125
    _nsb_bin="$(_noo_nvidia_smi_path)" || _nsb_bin=nvidia-smi
    (
        "$_nsb_bin" "$@" >"$_nsb_dir/out" 2>&1 </dev/null &
        _nsb_child=$!
        echo "$_nsb_child" >"$_nsb_dir/pid"
        _nsb_rc=0
        wait "$_nsb_child" || _nsb_rc=$?
        echo "$_nsb_rc" >"$_nsb_dir/rc.tmp" && mv "$_nsb_dir/rc.tmp" "$_nsb_dir/rc"
    ) >/dev/null 2>&1 </dev/null 9>&- &
    _nsb_sub=$!
    # Not "disown": dash has none, and a bash job-table entry is harmless.
    _nsb_ticks=$((_nsb_secs * 10))
    while [ ! -f "$_nsb_dir/rc" ] && [ "$_nsb_ticks" -gt 0 ]; do
        sleep 0.1 2>/dev/null || sleep 1
        _nsb_ticks=$((_nsb_ticks - 1))
    done
    if [ -f "$_nsb_dir/rc" ]; then
        _nsb_rc="$(cat "$_nsb_dir/rc")"
        cat "$_nsb_dir/out" 2>/dev/null || :
        rm -rf "$_nsb_dir" || :
        wait "$_nsb_sub" 2>/dev/null || :
        return "$_nsb_rc"
    fi
    _nsb_child="$(cat "$_nsb_dir/pid" 2>/dev/null)" || _nsb_child=""
    for _nsb_sig in TERM KILL; do
        [ -z "$_nsb_child" ] || kill "-$_nsb_sig" "$_nsb_child" 2>/dev/null || :
        kill "-$_nsb_sig" "$_nsb_sub" 2>/dev/null || :
    done
    rm -rf "$_nsb_dir" || :
    return 124
}

# What the NVIDIA GPU is doing: "ok" (answers a per-device query), "lost"
# (the driver is installed and cannot read the card: i277e, Xid 79/154, "GPU
# has fallen off the bus"), "busy" (the driver is there and the GPU did not
# answer within the deadline: on WSL2, a Windows program using it; or it could
# not be asked, for want of a temp dir: _NOO_GPU_NOT_ASKED=1), or "none"
# (no NVIDIA driver). `nvidia-smi -L` alone
# is not enough: it can list the card while the device-handle call the
# container runtime makes fails. The query asks only for the index, which every
# GPU answers: memory.total is "[N/A]" on a unified-memory GPU (GB10, Jetson),
# and that GPU is not lost. A card with no driver installed is "none": a box
# set up without the NVIDIA stack, not a fault. NOO_COMPOSE_GPU=1|0 overrides
# (docs/reference/env.md); 0 reads "none", the operator's choice of CPU.
#
# The answer is cached in _NOO_GPU_STATE for the life of the process, so a
# launcher run costs at most one deadline when the GPU is busy. A cache set
# inside $(...) dies with that subshell: call _compose_gpu_probe in the
# CURRENT shell first (the launchers do, before compose_file_args). The
# NOO_COMPOSE_GPU override is read first and never cached.
_NOO_GPU_STATE=""
_NOO_GPU_NOT_ASKED=""

_compose_gpu_state() {
    case "${NOO_COMPOSE_GPU:-}" in
        1) echo ok; return 0 ;;
        0) echo none; return 0 ;;
    esac
    _compose_gpu_probe
    echo "$_NOO_GPU_STATE"
}

# Fill _NOO_GPU_STATE (once) in the calling shell. No output. Always returns
# 0: a launcher under `set -e` calls it as a plain command.
_compose_gpu_probe() {
    case "${NOO_COMPOSE_GPU:-}" in 1|0) return 0 ;; esac
    _compose_gpu_ask_card
}

# The same, whatever NOO_COMPOSE_GPU says.
_compose_gpu_ask_card() {
    [ -n "$_NOO_GPU_STATE" ] && return 0
    if _noo_nvidia_smi_path >/dev/null; then
        _noo_gpu_secs=5
        _noo_gpu_rc=0
        _noo_nvidia_smi_bounded "$_noo_gpu_secs" -L >/dev/null 2>&1 || _noo_gpu_rc=$?
        if [ "$_noo_gpu_rc" -eq 0 ]; then
            _noo_gpu_q="$(_noo_nvidia_smi_bounded "$_noo_gpu_secs" --query-gpu=index --format=csv,noheader 2>&1)" || _noo_gpu_rc=$?
        fi
        if [ "$_noo_gpu_rc" -eq 124 ]; then
            _NOO_GPU_STATE=busy
        elif [ "$_noo_gpu_rc" -eq 125 ]; then
            # nvidia-smi was not run, so nothing says the card is lost.
            _NOO_GPU_STATE=busy
            _NOO_GPU_NOT_ASKED=1
        elif [ "$_noo_gpu_rc" -eq 0 ] \
            && ! printf '%s\n' "$_noo_gpu_q" | grep -qiE 'unknown error|unable to determine'; then
            _NOO_GPU_STATE=ok
        else
            _NOO_GPU_STATE=lost
        fi
        return 0
    fi
    _NOO_GPU_STATE=none
}

# A GPU the base can hand to ollama-embed? Probe, unless told. A busy GPU
# (the probe did not answer in time) keeps the overlay: dropping GPU backends
# on a restart because a game was loading would be worse than asking for them.
_compose_gpu_visible() {
    _compose_gpu_probe
    case "$(_compose_gpu_state)" in
        ok|busy) return 0 ;;
        *) return 1 ;;
    esac
}

# The card itself cannot be read. The launchers then leave nvidia-exporter out:
# it can only fail. Asked of the card also with NOO_COMPOSE_GPU=0, which puts
# the embedder on CPU and says nothing about the card: other services may be
# using it, and the exporter reports on them. NOO_COMPOSE_GPU=1 insists on it.
compose_gpu_lost() {
    [ "${NOO_COMPOSE_GPU:-}" != 1 ] || return 1
    _compose_gpu_ask_card
    [ "$_NOO_GPU_STATE" = lost ]
}

# This run puts ollama-embed on CPU on purpose: a person's choice, or a lost
# card. A container of it made with a GPU request is then recreated, never
# restarted as it is.
compose_embedder_on_cpu() {
    [ "${NOO_COMPOSE_GPU:-}" = 0 ] || compose_gpu_lost
}

# compose_gpu_notice <compose args> [-- SERVICE...] — one line when the driver
# lost the GPU, naming the cause and the choice; one when the GPU is busy; one
# when nvidia-smi is nowhere while Docker has the NVIDIA runtime. Silent
# otherwise. Without the overlay the base file gives the embedder
# NVIDIA_VISIBLE_DEVICES=void, so it starts on CPU and the core never waits on
# a device that cannot answer. The embedder and the exporter are named only by a
# run that has them: the services named after `--`, else what compose lists for
# <compose args>, whichever profile brings them. A run of named services leaves
# nothing out, so it does not say so.
# Launchers call it once, when the file list and the profiles are complete, with
# lib-stuck-container.sh (_noo_bounded) loaded.
# NOO_GPU_LOST=1 tells lib-stuck-container.sh the cause is already said, so a
# GPU backend held on the same start names itself without repeating it.
compose_gpu_notice() {
    _compose_gpu_probe
    case "$(_compose_gpu_state)" in
        lost)
            NOO_GPU_LOST=1; export NOO_GPU_LOST
            _compose_gpu_services "$@"
            case "$_cgn_embed$_cgn_exporter" in
                11) _cgn_what="the embedder starts on CPU and the GPU exporter is left out" ;;
                10) _cgn_what="the embedder starts on CPU" ;;
                01) _cgn_what="no service can use it, and the GPU exporter is left out" ;;
                *)  _cgn_what="no service can use it" ;;
            esac
            [ -n "$_cgn_svcs" ] || _cgn_what="a service that wants it runs on CPU or is left out"
            _cgn_back="then run noo stack start"
            [ "$_cgn_embed" = 0 ] || _cgn_back="then noo stack start puts the embedder on it again"
            echo "  the NVIDIA driver lost the GPU (nvidia-smi cannot read it): $_cgn_what; reboot to get the GPU back, $_cgn_back" >&2 ;;
        none)
            if [ "${NOO_COMPOSE_GPU:-}" != 0 ] \
                && _noo_bounded "${NOO_DOCKER_PROBE_SECS:-10}" docker info --format '{{json .Runtimes}}' 2>/dev/null | grep -q nvidia \
                && _compose_gpu_services "$@" && [ "$_cgn_embed" = 1 ]; then
                echo "  nvidia-smi was not found, although Docker has the NVIDIA runtime: an embedder container (ollama-embed) created now runs on CPU; to create it for the GPU: NOO_COMPOSE_GPU=1 noo stack start" >&2
            fi ;;
        busy)
            if [ -n "$_NOO_GPU_NOT_ASKED" ]; then
                echo "  the GPU was not asked: no temp dir for nvidia-smi's answer (TMPDIR=${TMPDIR:-/tmp}); the GPU overlay is kept" >&2
                return 0
            fi
            echo "  the GPU did not answer nvidia-smi within 5 s (busy: on WSL2 a Windows program is likely using it); the GPU overlay is kept" >&2 ;;
    esac
    return 0
}

# What the notice asks about this run: _cgn_svcs, its services (empty when
# compose cannot list them), _cgn_embed=1 when ollama-embed is one of them,
# _cgn_exporter=1 when it is a whole run with nvidia-exporter to leave out.
_compose_gpu_services() {
    _cgn_args=""; _cgn_embed=0; _cgn_exporter=0
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do _cgn_args="$_cgn_args $1"; shift; done
    [ $# -eq 0 ] || shift
    _cgn_named=$#; _cgn_svcs="$*"
    if [ "$_cgn_named" -eq 0 ]; then
        # shellcheck disable=SC2086
        _cgn_svcs="$(docker compose $_cgn_args config --services 2>/dev/null | tr '\n' ' ')" || _cgn_svcs=""
        case " $_cgn_svcs " in *" nvidia-exporter "*) _cgn_exporter=1 ;; esac
    fi
    case " $_cgn_svcs " in *" ollama-embed "*) _cgn_embed=1 ;; esac
    return 0
}

compose_file_list() {
    _cfl_root="${1:-.}"
    printf '%s\n' "$_cfl_root/docker-compose.cluster.yml"
    if [ -f "$_cfl_root/docker-compose.gpu-embed.yml" ] && _compose_gpu_visible; then
        printf '%s\n' "$_cfl_root/docker-compose.gpu-embed.yml"
    fi
    if [ -f "$_cfl_root/docker-compose.override.yml" ]; then
        printf '%s\n' "$_cfl_root/docker-compose.override.yml"
    fi
    # Add-on overlays: lib-addons echoes "-f <path>" pairs; keep the paths.
    _cfl_addons="$(addon_compose_overlay_args)"
    if [ -n "$_cfl_addons" ]; then
        set -- $_cfl_addons
        while [ $# -gt 0 ]; do
            [ "$1" = "-f" ] && shift
            [ $# -gt 0 ] && printf '%s\n' "$1" && shift
        done
    fi
    if [ "${DIST_MODE:-0}" = 1 ] && [ -n "${DIST_COMPOSE_FILE:-}" ]; then
        printf '%s\n' "$DIST_COMPOSE_FILE"
    fi
}

compose_file_args() {
    _cfa=""
    for _f in $(compose_file_list "${1:-.}"); do
        _cfa="$_cfa -f $_f"
    done
    printf '%s' "${_cfa# }"
}

# The compose project of this install: COMPOSE_PROJECT_NAME, else the cluster
# file's name:, else noomesh. ONE answer for the report and the removal below.
_compose_project_name() {
    _cpn="${COMPOSE_PROJECT_NAME:-}"
    if [ -z "$_cpn" ]; then
        _cpn="$(sed -n 's/^name:[[:space:]]*//p' "${1:-.}/docker-compose.cluster.yml" 2>/dev/null | head -n1)"
        _cpn="${_cpn:-noomesh}"
    fi
    printf '%s' "$_cpn"
}

# ── Remove containers of RETIRED services, and only those (186b step 4) ────
#
# config/retired-services.txt (<service>  <YYYY-MM-DD>  <PR>, whole-line `#`
# comments) lists compose services the repo removed on purpose; `up` leaves
# their container running (noo-cluster-executor ran two days after #98, root,
# with ~/.ssh mounted). Before the whole-stack `up` the launcher removes every
# container, running OR stopped, of THIS install's project whose
# com.docker.compose.service label is on that list, one line each:
#
#   - removed <name>: service <svc> was retired on <date> (<PR>)
#
# This is the only automatic removal and it is safe by declaration. It never
# removes a container whose service is not on the list, one with no service
# label (agent-managed backends), or one of another project. Exit status is
# unchanged: a failed rm prints a line and the loop goes on; a list or a
# docker call it cannot read is said, never read as "nothing retired".
# $1 is the install root (the dir holding config/ and the compose files).
compose_remove_retired() {
    _crr_list="${1:-.}/config/retired-services.txt"
    if [ ! -r "$_crr_list" ]; then
        echo "! could not read $_crr_list, so retired services were NOT checked (not a pass): noo doctor orphans" >&2
        return 0
    fi
    _crr_proj="$(_compose_project_name "${1:-.}")"
    if ! _crr_run="$(docker ps -a --filter "label=com.docker.compose.project=$_crr_proj" \
            --format '{{.Label "com.docker.compose.service"}} {{.Names}}' 2>/dev/null)"; then
        echo "! could not list the containers of project $_crr_proj, so retired services were NOT checked (not a pass): noo doctor orphans" >&2
        return 0
    fi
    printf '%s\n' "$_crr_run" | while read -r _crr_svc _crr_name; do
        [ -n "$_crr_svc" ] && [ -n "$_crr_name" ] || continue
        # "L <date> <PR…>" when the service is on the list; "L" alone is still a hit.
        _crr_meta="$(awk -v s="$_crr_svc" '$1 == s { r = "L"; for (i = 2; i <= NF; i++) r = r " " $i; print r; exit }' "$_crr_list")"
        [ -n "$_crr_meta" ] || continue
        set -f
        set -- $_crr_meta
        shift
        _crr_date="${1:-}"
        [ $# -gt 0 ] && shift
        _crr_pr="$*"
        # A container Docker does not answer for (lib-stuck-container.sh) is
        # never touched: `docker rm -f` on it hangs with it.
        if declare -F noo_name_is_held >/dev/null && noo_name_is_held "$_crr_name"; then
            echo "! not removing $_crr_name (service $_crr_svc was retired on $_crr_date ($_crr_pr)): Docker does not answer for it; after a reboot of this host: docker rm -f $_crr_name" >&2
            continue
        fi
        if docker rm -f "$_crr_name" >/dev/null 2>&1; then
            echo "- removed $_crr_name: service $_crr_svc was retired on $_crr_date ($_crr_pr)"
        else
            echo "! could not remove $_crr_name (service $_crr_svc was retired on $_crr_date ($_crr_pr)): docker rm -f $_crr_name" >&2
        fi
    done
    return 0
}

# ── Report (never reap) containers no compose file of this install declares ─
#
# `up` does not stop a container whose service was deleted from the compose
# files (noo-cluster-executor ran two days after #98), and `up --remove-orphans`
# is NEVER the answer: compose computes orphans against the services and
# profiles of THAT invocation, and every call shape we have hands it a partial
# picture (targeted services, profile set, add-on overlays that come and go).
# So after a whole-stack `up` the launcher only SAYS what is left over:
#
#   ! <name> is not declared by any compose file of this install: docker rm -f <name>
#
# Declared = a service in $COMPOSE_FILES evaluated with --profile '*' (every
# profile counts). Project = COMPOSE_PROJECT_NAME, else the cluster file's
# name:, else noomesh (the pattern bootRestoreScript uses). Containers with
# no com.docker.compose.service label (agent-managed backends) are never
# candidates. Exit status is unchanged: this always returns 0, and when it
# cannot compare it says so rather than reading as clean.
compose_report_undeclared() {
    _cru_proj="$(_compose_project_name "${1:-.}")"
    # shellcheck disable=SC2086
    if ! _cru_decl="$(docker compose $COMPOSE_FILES --profile '*' config --services 2>/dev/null)" || [ -z "$_cru_decl" ]; then
        echo "! could not read the compose services of this install, so running containers were NOT compared with them (not a pass): noo doctor orphans" >&2
        return 0
    fi
    if ! _cru_run="$(docker ps --filter "label=com.docker.compose.project=$_cru_proj" \
            --format '{{.Label "com.docker.compose.service"}} {{.Names}}' 2>/dev/null)"; then
        echo "! could not list the running containers of project $_cru_proj, so they were NOT compared with the compose files (not a pass): noo doctor orphans" >&2
        return 0
    fi
    printf '%s\n' "$_cru_run" | while read -r _cru_svc _cru_name; do
        [ -n "$_cru_svc" ] && [ -n "$_cru_name" ] || continue
        printf '%s\n' "$_cru_decl" | grep -qxF -- "$_cru_svc" && continue
        echo "! $_cru_name is not declared by any compose file of this install: docker rm -f $_cru_name" >&2
    done
    return 0
}

# ── Running containers of a profile this stack does not run ───────────────
#
# A whole-stack `up` starts only the active profiles' services and leaves a
# RUNNING container of any other declared service alone: compose ignores
# unselected profiles, `--remove-orphans` is never passed (above), and
# noo_created_guard removes only Created ones. ctrl kept a
# `noo-stunnel-ollama` (profile ollama, stunnel v0.6.2, created 2026-10-15)
# Up for a month after the controller stopped running that profile, and the
# 0.6.25 `stack images` gate failed on it. So, after the up, the launcher
# records what this stack runs and SAYS what else is running (report, never
# reap):
#
#   ! <name> is from a profile this stack does not run (service <svc>): docker stop <name> && docker rm <name>
#
# STACK_SERVICES_FILE (`.noo-stack-services` in the install root) is what
# `noo cluster verify` reads to tell such a container from a stack service on
# an old image: `# project <name>`, then one active service per line.
STACK_SERVICES_FILE=".noo-stack-services"

# compose_record_active DIR "$ACTIVE_SVCS" — write DIR/.noo-stack-services
# atomically. Only after a WHOLE-stack up: a targeted start's set is partial.
compose_record_active() {
    _cra_dir="${1:-.}"; _cra_proj="$(_compose_project_name "$_cra_dir")"
    _cra_tmp="$_cra_dir/$STACK_SERVICES_FILE.tmp.$$"
    { printf '# project %s\n' "$_cra_proj"; printf '%s\n' "$2" | sed '/^$/d' | sort -u; } > "$_cra_tmp" 2>/dev/null \
        && mv -f "$_cra_tmp" "$_cra_dir/$STACK_SERVICES_FILE" 2>/dev/null \
        || { rm -f "$_cra_tmp" 2>/dev/null; echo "! could not record this stack's services in $STACK_SERVICES_FILE: verify cannot tell a leftover container from a stale one" >&2; }
    return 0
}

# ── Services running without the GPU they want ────────────────────────────
#
# GPU_DEGRADED_FILE (`.noo-gpu-degraded` in the install root, mode 0644). The
# exact format, for whatever reads it:
#
#   <service> <reason> <time>\n
#
#   - one line per service, three fields, ONE space between them; no header,
#     no comment, no blank line; a service appears at most once;
#   - <service> is the COMPOSE service name (ollama-embed), not the container's;
#   - <reason> is `lost` (the driver cannot read its card, so this start ran
#     ollama-embed on CPU and left nvidia-exporter out) or `held` (the
#     container was asked to start with the GPU and the GPU did not answer:
#     lib-stuck-container.sh; it is not running);
#   - <time> is unix seconds, when the service was first recorded with that
#     reason. A later start that finds the same reason keeps it.
#
# The file is what the launchers last saw, not what runs now: a container can
# be started, stopped or recreated without a launcher, a write can fail, and a
# start that could not bring the stack up adds lines and removes none. A reader
# checks the container (and, for `lost`, its NVIDIA_VISIBLE_DEVICES) before it
# acts on a line, and does not read a missing file as proof that everything
# has its GPU. The file is never left empty.
#
# Not covered: the GPU tier services (vllm, ollama, llamacpp) that drop out of
# the profile set while the card cannot be read. They are recorded only when
# `held`. A person's choice of CPU (NOO_COMPOSE_GPU=0) concerns ollama-embed: it
# is not recorded then, and a start removes its line, for there is nothing to
# recover from. Every other service is recorded as without that choice.
GPU_DEGRADED_FILE=".noo-gpu-degraded"

# compose_record_gpu DIR all|named|restart RC "SERVICES" — bring the record up
# to date after an `up`. SERVICES is what the run was asked for,
# nvidia-exporter included when only the lost GPU kept it out. RC is the
# `up`'s status.
#   added    on `lost`, ollama-embed and (not for `named`, which leaves nothing
#            out) nvidia-exporter when in SERVICES; every service in
#            NOO_GPU_HELD_SERVICES. Never ollama-embed with NOO_COMPOSE_GPU=0.
#   removed  only when the `up` brought its services up (0 or 75): the lines of
#            SERVICES, and with `all` (the whole stack) every other line too,
#            for a service the stack no longer runs. A service the run left out
#            (noo_service_is_left_out) keeps its line.
# Written to a temp file and moved into place; always returns 0: a record that
# cannot be written is said, and the start goes on.
compose_record_gpu() {
    _crg_file="${1:-.}/$GPU_DEGRADED_FILE"; _crg_tmp="$_crg_file.tmp.$$"
    _crg_svcs=" $(printf '%s' "$4" | tr '\n' ' ') "
    _crg_keep=" ${NOO_ISOLATED_SERVICES:-} ${NOO_EXCLUDED_SERVICES:-} "
    _crg_new=""; _crg_drop=""; _crg_chosen=""
    [ "${NOO_COMPOSE_GPU:-}" != 0 ] || _crg_chosen=ollama-embed
    if compose_gpu_lost; then
        _crg_lost="ollama-embed nvidia-exporter"
        [ "$2" != named ] || _crg_lost=ollama-embed
        for _crg_s in $_crg_lost; do
            [ "$_crg_s" != "$_crg_chosen" ] || continue
            case "$_crg_svcs" in *" $_crg_s "*) ;; *) continue ;; esac
            # Docker does not answer for it: a reboot's business, not the GPU's.
            case "$_crg_keep" in *" $_crg_s "*) continue ;; esac
            _crg_new="$_crg_new$_crg_s lost;"
        done
    fi
    for _crg_s in ${NOO_GPU_HELD_SERVICES:-}; do
        [ "$_crg_s" = "$_crg_chosen" ] || _crg_new="$_crg_new$_crg_s held;"
    done
    if [ "$3" = 0 ] || [ "$3" = "${NOO_EXIT_STACK_PARTIAL:-75}" ]; then
        _crg_drop="$_crg_svcs"
        # An empty list with `all` is a compose that could not answer, not an empty stack.
        case "$2:$_crg_svcs" in all:*[!\ ]*) _crg_drop="*" ;; esac
    fi
    _crg_old="$_crg_file"; [ -r "$_crg_old" ] || _crg_old=/dev/null
    if [ ! -d "$_crg_file" ] && awk -v new="$_crg_new" -v drop="$_crg_drop" -v keep="$_crg_keep" -v now="$(date +%s)" '
            BEGIN {
                n = split(new, a, ";")
                for (i = 1; i <= n; i++) if (split(a[i], p, " ") == 2) {
                    if (!(p[1] in why)) order[++m] = p[1]
                    why[p[1]] = p[2]; since[p[1]] = now
                }
            }
            NF != 3 || $3 !~ /^[0-9]+$/ { next }
            $1 in why { if ($2 == why[$1]) since[$1] = $3; next }
            !index(keep, " " $1 " ") && (drop == "*" || index(drop, " " $1 " ")) { next }
            { print $1, $2, $3 }
            END { for (i = 1; i <= m; i++) print order[i], why[order[i]], since[order[i]] }
        ' "$_crg_old" 2>/dev/null > "$_crg_tmp"; then
        if [ ! -s "$_crg_tmp" ]; then
            rm -f "$_crg_tmp" "$_crg_file" 2>/dev/null && return 0
        elif chmod 0644 "$_crg_tmp" 2>/dev/null && mv -f "$_crg_tmp" "$_crg_file" 2>/dev/null; then
            return 0
        fi
    fi
    rm -f "$_crg_tmp" 2>/dev/null || :
    echo "! could not update $GPU_DEGRADED_FILE: the services running without the GPU are not recorded" >&2
    return 0
}

# compose_gpu_recorded DIR lost|held — the services recorded with that reason,
# one per line.
compose_gpu_recorded() {
    [ -f "${1:-.}/$GPU_DEGRADED_FILE" ] || return 0
    awk -v why="$2" 'NF == 3 && $2 == why { print $1 }' "${1:-.}/$GPU_DEGRADED_FILE" 2>/dev/null || :
}

# compose_report_out_of_profile DIR "$ACTIVE_SVCS" — say each RUNNING
# container of this project whose service is declared but not active. Never
# stops or removes anything; always returns 0.
compose_report_out_of_profile() {
    _crp_proj="$(_compose_project_name "${1:-.}")"
    if ! _crp_run="$(docker ps --filter "label=com.docker.compose.project=$_crp_proj" \
            --format '{{.Label "com.docker.compose.service"}} {{.Names}}' 2>/dev/null)"; then
        echo "! could not list the running containers of project $_crp_proj, so containers of other profiles were NOT looked for (not a pass)" >&2
        return 0
    fi
    printf '%s\n' "$_crp_run" | while read -r _crp_svc _crp_name; do
        [ -n "$_crp_svc" ] && [ -n "$_crp_name" ] || continue
        printf '%s\n' "$2" | grep -qxF -- "$_crp_svc" && continue
        echo "! $_crp_name is from a profile this stack does not run (service $_crp_svc): docker stop $_crp_name && docker rm $_crp_name" >&2
    done
    return 0
}

# ── Compose v2 is a prerequisite, and a pull failure says WHY ─────────────
#
# Ubuntu's `docker.io` ships WITHOUT the compose v2 plugin (separate
# `docker-compose-v2` package; Docker's own apt repo calls it
# `docker-compose-plugin`). Without it `docker compose …` is the v1-less
# shim: "unknown shorthand flag: 'f' in -f", exit 125 — and the pull retry
# loop used to read that as a network failure. Semantics, same as the
# onboard prerequisites step (noo-cli/src/onboard/steps.rs):
#   compose ABSENT                 -> require_compose_v2 fails, names the package
#   compose OLD (v1 binary only)   -> the same failure: `docker compose` is the
#                                     v2 plugin; the v1 `docker-compose` is not used
#   compose present, pull fails    -> the pull loop shows compose's real last line

# The package that supplies the plugin. NOO_OS_RELEASE lets a test point at a
# fake os-release; docker-ce (dpkg) means Docker's own apt repository.
compose_v2_package() {
    _osr="${NOO_OS_RELEASE:-/etc/os-release}"
    _id="$(sed -n 's/^ID=//p' "$_osr" 2>/dev/null | tr -d '"' | head -n1)"
    _like="$(sed -n 's/^ID_LIKE=//p' "$_osr" 2>/dev/null | tr -d '"' | head -n1)"
    case " $_id $_like " in
        *" ubuntu "*|*" debian "*)
            if dpkg-query -W docker-ce >/dev/null 2>&1; then
                echo docker-compose-plugin
            else
                echo docker-compose-v2
            fi ;;
        *) echo "" ;;
    esac
}

# 0 when the v2 plugin answers; otherwise one stderr line naming the missing
# plugin and the package, return 1 (callers exit; never enter the retry loop).
require_compose_v2() {
    docker compose version >/dev/null 2>&1 && return 0
    _pkg="$(compose_v2_package)"
    if [ -n "$_pkg" ]; then
        _msg="the Docker Compose v2 plugin is missing — sudo apt install $_pkg (the old docker-compose does not count)"
    else
        _msg="the Docker Compose v2 plugin is missing — install it (the old docker-compose does not count): https://docs.docker.com/compose/install/linux/"
    fi
    if command -v ui_failed >/dev/null 2>&1; then ui_failed "$_msg"; else echo "ERROR: $_msg" >&2; fi
    return 1
}

# compose_pull ERRFILE ARGS... - one attempt of the dist pull; ARGS are the
# compose arguments up to and including `pull` and its services.
#
# On a real terminal (fd 2 is a tty, TERM is not dumb) compose writes straight
# to it and draws its in-place display, like `up` does; ERRFILE is left empty
# and the failure reason is whatever compose printed on screen. Anywhere else
# (a log, CI, a pipe) the output is teed into ERRFILE so a failed attempt can
# quote its LAST line, and compose prints plain progress, which is what a log
# wants.
#
# The output must not be piped on a terminal. A piped compose cannot query
# the console, so even with `--progress tty` it draws every frame below the
# last instead of over it: dozens of repeated "Pulling" blocks per image
# (seen live on the v0.2.95 roll). Returns compose's own exit status.
compose_pull() {
    _cp_err="$1"; shift
    : > "$_cp_err"
    if [ -t 2 ] && [ "${TERM:-dumb}" != dumb ]; then
        docker compose "$@" >&2
        return $?
    fi
    docker compose "$@" 2>&1 | tee "$_cp_err" >&2
    return "${PIPESTATUS[0]}"
}

# Last non-empty line of a captured stderr file, ANSI and carriage returns
# stripped (compose redraws progress with \r).
last_error_line() {
    [ -s "${1:-}" ] || return 0
    tr '\r' '\n' < "$1" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' | grep -v '^[[:space:]]*$' | tail -n 1
}
