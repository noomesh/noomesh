#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC


# Single-flight across every compose-mutating entry point (an earlier change —
# the 2026-07-31 outage was two recreate paths interleaving).
source "$(dirname "${BASH_SOURCE[0]}")/lib-compose-lock.sh"
acquire_compose_lock || exit 1
# Restart Mesh services


# fu 46: derive the per-instance namespace (project, container prefix,
# network, ports) before any compose invocation — stop/status/logs must
# address the same project start created.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib-instance.sh"
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib-ui.sh"


# Auto-include override file if it exists (user directory mounts)

# Resolve the cluster-plane bind address (auto-detect tailnet IP) before up.
# shellcheck source=scripts/lib-bind-addr.sh
_LIBDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$_LIBDIR/lib-bind-addr.sh"
resolve_bind_addr || exit 1   # an unset NOO_BIND_MODE is a refusal (lib-bind-addr.sh); no set -e here, so check it
resolve_location
# The `noo.inputs` labels (lib-start-inputs.sh): every `up` below carries
# the ones `noo stack start` computes, so what a restart recreates is not
# recreated again by the next plain start. Sourced before load_secrets, whose
# secret-file writer leaves the keyed digests the labels read.
source "$_LIBDIR/lib-start-inputs.sh"
# Load secrets (no-op unless NOO_SECRETS_BACKEND=sops; fails closed on decrypt error).
source "$_LIBDIR/lib-secrets.sh"
load_secrets || { echo "aborting: secrets load failed" >&2; exit 1; }
require_core_secrets || exit 1
# Deployment config: noomesh.yaml `compose_env:` -> environment, so
# compose can interpolate ${VAR} from something other than .env.
# Non-fatal: config has compose-side defaults, and a missing knob must
# not block a launch the way a missing credential does.
source "$_LIBDIR/lib-config.sh"
# The add-on decision, from the SAME helper start.sh and rebuild.sh use.
# `secrets rotate` runs this script with --force; a restart that cannot see
# the add-on profiles recreates every core consumer and leaves the add-ons
# on the old secrets (noo-trellion-intel, 2026-09-14 → 18).
source "$_LIBDIR/lib-addons.sh"
# The gateway's launcher-exported compose env, as start and rebuild set it:
# without it a forced restart renders the gateway differently and the next
# plain start recreates it.
addons_export_launcher_env
# A retired key left in .env or the sops store is inert; say so (start and
# rebuild do the same).
warn_retired_env_keys
load_config || echo "warning: config load reported problems (continuing)" >&2
# Stuck-in-Created self-heal for recreates (the 2026-08-20 74-min wedge).
source "$_LIBDIR/lib-created-guard.sh"
source "$_LIBDIR/lib-stuck-container.sh"
# Refuse an `up` whose bind-mount sources are missing or the wrong type.
source "$_LIBDIR/lib-bind-sources.sh"
# Refuse ANY restart while an enabled system lacks its credentials: even a
# plain `compose restart` brings the gateway back reading noomesh.yaml, and
# it will not start without them.
check_system_credentials || exit 1
# Refuse ANY restart of an install whose secrets sit in plaintext .env
#.
check_secrets_at_rest || exit 1
# ...and a restart onto a closed encrypted state volume (i10a).
source "$_LIBDIR/lib-state-volume.sh"
check_state_volume_open || exit 1
# ...and a start whose data root is not on the filesystem it was recorded on
# (a missing data disk must never let postgres initialise an empty database).
source "$_LIBDIR/lib-data-root-mount.sh"
check_data_root_mount || exit 1

# ── Distribution overlay (first-contact finding #43, unified in #43b) ───
# Restart must speak dist too: without this, `restart --force` on a dist/
# standalone install rendered compose WITHOUT docker-compose.dist.yml and
# tried to BUILD images from Dockerfiles the install does not ship
# ("open Dockerfile.sandbox: no such file", live 2026-08-25). The block
# itself now lives in lib-dist.sh, shared with every other compose consumer.
source "$_LIBDIR/lib-dist.sh"
apply_dist_mode "."
# Same floor as noomesh-start.sh --dist: this compose file delivers the
# gateway's and worker's secrets as files, which an image below
# x-noo-secrets-floor does not read. `secrets rotate` runs this script too.
if [ "${DIST_MODE:-0}" = 1 ]; then
    require_secrets_floor "." "$NOO_IMAGE_TAG" || exit 1
    # The signed digests, exactly as noomesh-start.sh loads them (one reader,
    # lib-dist.sh). Without this `restart --force` recreated every core
    # container by TAG - `gateway:v0.6.5-rc.1`, `ollama/ollama:0.40.5`, no
    # @sha256 (0.6.5-rc.1 rehearsal). dist_reassert_pins drops any stale
    # NOO_IMAGE_DIGEST_* load_secrets exported above.
    DIST_TAG="$NOO_IMAGE_TAG"
    dist_load_stack_lock "$DIST_TAG"
    dist_reassert_pins
fi
# A recreate under distribution mode runs the lock's digests or refuses; a
# plain `compose restart` keeps the containers' images and needs no lock.
restart_require_lock() {
    [ "${DIST_MODE:-0}" = 1 ] || return 0
    dist_require_lock "$DIST_TAG" "recreate"
}
# Licensed add-ons run only their signed, local pins for this tag (see
# lib-dist.sh require_addon_pins); restart never pulls one either. An add-on
# whose pin does not verify is left out (REFUSED, by name); the rest restarts.
require_addon_pins || exit 1
# Their declared runtime inputs (resources.json) and held GPU/socket
# services (lib-dist.sh); an add-on whose input cannot be produced is refused.
addon_resources_materialise || exit 1
# The verified add-ons' bundle declarations, for the gateway (lib-dist.sh).
addon_decls_materialise || exit 1

DEFAULT_PROFILE="controller"

# Map service names to required Docker Compose profiles
service_profile() {
    case $1 in
        vllm)       echo "gpu-tier1" ;;
        airllm)     echo "gpu-tier1" ;;
        llamacpp)   echo "gpu-tier2" ;;
        ollama)     echo "gpu-tier2" ;;
        # whisper / piper: the voice OVERLAY — no profile.
        # trellion: the trellion OVERLAY — no profile.
        # licensed add-ons: OVERLAYS from their signed bundles — visible
        # whenever the add-on is on, no profile to map.
        *)          echo "" ;;
    esac
}

# Detect GPU tier: Tier 1 (>=10GB VRAM), Tier 2 (4-10GB), or none
# The VRAM read is bounded (a stuck WSL2 GPU reads as "unknown": no tier).
detect_gpu_tier() {
    if ! command -v nvidia-smi &>/dev/null; then
        echo ""
        return
    fi
    local vram_mb
    vram_mb=$(_noo_nvidia_smi_bounded 5 --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | head -1 | tr -d ' ')
    # Guard (same as noomesh-rebuild.sh): nvidia-smi can print an error to
    # stdout ("Failed to initialize NVML: ..."), which would reach the
    # arithmetic below and abort the script. Only a purely numeric value is
    # a VRAM reading; anything else means "no usable GPU here".
    if ! [[ "$vram_mb" =~ ^[0-9]+$ ]] || [ "$vram_mb" = "0" ]; then
        echo ""
        return
    fi
    local vram_gb=$(( vram_mb / 1024 ))
    if [ "$vram_gb" -ge 10 ]; then
        echo "gpu-tier1"
    elif [ "$vram_gb" -ge 4 ]; then
        echo "gpu-tier2"
    else
        echo ""
    fi
}

PROFILE=""
SERVICES=()
FORCE_RECREATE=false
# --data-warning-shown: onboard's posture relaunch, whose services step
# already printed the noo-data "NOT bound" warning. Set from the argument
# only (assigned here, so the environment cannot preset it).
DATA_WARNED_ARG=""
# --unless-on-gpu: noo-hostd's gpu-recover, putting the embedder back on CPU
# after a move to the GPU that it could not see the end of.
UNLESS_ON_GPU=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --profile)
            PROFILE="$2"
            shift 2
            ;;
        --profile=*)
            PROFILE="${1#*=}"
            shift
            ;;
        --force)
            FORCE_RECREATE=true
            shift
            ;;
        --data-warning-shown)
            DATA_WARNED_ARG="--already-warned"
            shift
            ;;
        --unless-on-gpu)
            UNLESS_ON_GPU=1
            shift
            ;;
        *)
            SERVICES+=("$1")
            shift
            ;;
    esac
done

if [ -n "$UNLESS_ON_GPU" ] && { [ "$FORCE_RECREATE" != true ] || [ "${SERVICES[*]}" != ollama-embed ]; }; then
    echo "ERROR: --unless-on-gpu goes with --force and ollama-embed alone: noomesh-restart.sh --force --unless-on-gpu ollama-embed. Nothing was restarted." >&2
    exit 2
fi

if [ -z "$PROFILE" ]; then
    # Same resolution as noomesh-start.sh: the persisted install profile
    # (NOO_DEFAULT_PROFILE in .env, written by onboard) wins over the
    # controller default. Without this, `noo stack restart` on a
    # standalone box ran with the controller profile (host8 2026-09-02:
    # the standalone OLLAMA_URL default never fired on restart).
    if [ -z "${NOO_DEFAULT_PROFILE:-}" ] && [ -f ".env" ]; then
        NOO_DEFAULT_PROFILE="$(grep -E '^[[:space:]]*NOO_DEFAULT_PROFILE=' .env | tail -1 | cut -d= -f2- | tr -d ' \t\r"')"
    fi
    if [ -z "${NOO_DEFAULT_PROFILE:-}" ] && [ -f ".noo-standalone" ]; then
        NOO_DEFAULT_PROFILE="standalone"
    fi
    PROFILE="${NOO_DEFAULT_PROFILE:-$DEFAULT_PROFILE}"
fi
# A licensed add-on is an overlay, not a profile — restart must carry it or a
# rotation recreates the stack without it and leaves the old one running.
# The file list has ONE home. Evaluated here, after
# dist mode and the add-on map are both known.
. "$_LIBDIR/lib-compose.sh"
. "$_LIBDIR/lib-restart.sh"
_compose_gpu_probe   # in THIS shell, so the notice below reuses the answer
COMPOSE_FILES="$(compose_file_args .)"

# Standalone: the single ollama-embed serves chat too (gateway static
# fallback, stack-v0.2.5). An install whose .env predates that (0.3.31
# wrote none) must not fall to the compose default `stunnel-ollama`, which
# does not exist on this profile — default it HERE, where the profile is
# known, so every existing install converges on its next start.
#
# The door is the stunnel-ollama-embed sidecar (mTLS, client certificate
# required), never the container's plain :11434. An .env written before
# the sidecar carries the plaintext literal in up to three variables;
# an exported value beats .env in compose interpolation, so rewrite the
# exact legacy literal here (loudly) until `noo onboard --only env`
# converges the file. Anything else the operator set is left alone.
if { [ "$PROFILE" = "standalone" ] || [ -f ".noo-standalone" ]; }; then
    if [ -z "${OLLAMA_URL:-}" ]; then
        export OLLAMA_URL="https://noo-stunnel-ollama-embed:11434"
    fi
    for _v in OLLAMA_URL PAGEINDEX_EMBEDDING_URL; do
        _cur="$(eval "printf '%s' \"\${$_v:-}\"")"
        if [ -z "$_cur" ] && [ -f ".env" ]; then
            _cur="$(grep -E "^[[:space:]]*$_v=" .env | tail -1 | cut -d= -f2- | tr -d ' \t\r"')"
        fi
        if [ "$_cur" = "http://ollama-embed:11434" ]; then
            echo "WARN: $_v=http://ollama-embed:11434 is the plaintext door; using https://noo-stunnel-ollama-embed:11434 (run: noo onboard --only env)" >&2
            export "$_v=https://noo-stunnel-ollama-embed:11434"
        fi
    done
    unset _v _cur
fi

# Build profile args, auto-detecting GPU profiles from service names
PROFILE_ARGS="--profile $PROFILE"
# Every add-on is an OVERLAY in COMPOSE_FILES (lib-compose.sh); there are no
# add-on profiles left to select.

# Auto-detect GPU tier on controller and add the inference profile
if [ "$PROFILE" = "controller" ]; then
    GPU_TIER=$(detect_gpu_tier)
    if [ -n "$GPU_TIER" ]; then
        PROFILE_ARGS="$PROFILE_ARGS --profile $GPU_TIER"
    fi
fi

for svc in "${SERVICES[@]}"; do
    p=$(service_profile "$svc")
    if [ -n "$p" ]; then
        PROFILE_ARGS="$PROFILE_ARGS --profile $p"
    fi
done
# Profiles the operator enabled in COMPOSE_PROFILES (compose ignores that
# variable beside our own --profile flags; lib-config.sh).
PROFILE_ARGS="$PROFILE_ARGS $(operator_profile_args)"
derive_profile_env
# Grafana, Loki and Tempo: on unless noomesh.yaml declares
# `cluster.monitoring: lean` (unset = full; lib-config.sh).
PROFILE_ARGS="$PROFILE_ARGS $(monitoring_profile_args)"
# shellcheck disable=SC2086
compose_gpu_notice $COMPOSE_FILES $PROFILE_ARGS -- ${SERVICES[@]+"${SERVICES[@]}"}
# Every add-on service compose renders must run exactly its verified pin
# (require_addon_pins above exported them); empty render = refusal. Dist only.
# Rendered with the SAME --profile flags `up` gets: without them compose can
# reject the whole project (a COMPOSE_PROFILES profile whose service depends
# on one only the launcher's own profile defines).
# shellcheck disable=SC2086
dist_assert_addon_refs $COMPOSE_FILES $PROFILE_ARGS || exit 1

# restart_recreate_on_cpu SERVICE... — recreate the embedder (and its door when
# named) from the CPU definition (lib-restart.sh restart_embedder_needs_cpu),
# record it, and heal a container left Created. A subshell: a refusal's `exit`
# leaves only this, and the caller restarts the other services. Non-zero (said)
# when it did not work.
restart_recreate_on_cpu() (
    ui_note "$_EMBED: recreating it on CPU instead of restarting it"
    restart_require_lock || exit 1
    start_inputs_label_for_up "$@" || exit 1
    # shellcheck disable=SC2086
    check_bind_sources --no-deps "$@" || exit 1
    docker compose $COMPOSE_FILES $PROFILE_ARGS up -d --no-build --no-deps --force-recreate "$@" || {
        _rc=$?
        start_inputs_discard_state
        ui_failed "compose failed (exit $_rc) recreating $* on CPU; the other services are restarted"
        exit "$_rc"
    }
    start_inputs_commit_state
    compose_record_gpu . named 0 "$_EMBED" || :
    # shellcheck disable=SC2046
    NOO_CREATED_GUARD_SERVICES="$*" noo_created_guard $(noo_stack_ps_ids "$@")
    # shellcheck disable=SC2086
    [ -z "$(restart_not_running $COMPOSE_FILES $PROFILE_ARGS -- "$@")" ] || {
        ui_failed "not running after recreating $* on CPU; the other services are restarted"
        exit 1
    }
)
_embed_failed=""   # what restart_recreate_on_cpu did not recreate, for the last line

if [ ${#SERVICES[@]} -eq 0 ]; then
    ui_phase "Stack"
    ui_step "Restarting all services (profile $PROFILE)"
    # The gateway's own dirs on noo-data (uid 65532), as noomesh-start.sh
    # makes them: a restart can be the first start of a new gateway image.
    noo_prepare_gateway_data_dirs $DATA_WARNED_ARG || { echo "aborting: the noo-data volume could not be made as compose declares it (above)" >&2; exit 1; }
    # Before anything inspects a container: ask Docker about each one, bounded.
    # One it does not answer for is named and left out of everything below
    # (lib-stuck-container.sh); no answer at all stops the restart here.
    # shellcheck disable=SC2086
    noo_hold_hung "" compose $COMPOSE_FILES $PROFILE_ARGS || { ui_close_failed "Docker is not answering: nothing was restarted"; exit 1; }
    if [ "$FORCE_RECREATE" = true ]; then
        # Same service arithmetic as noomesh-start.sh: the profile's set,
        # minus the GPU-only exporter when this daemon has no NVIDIA
        # runtime (it carries the standalone profile since fleet logging
        # phase 0; on a CPU box `up` left it Created with "could not select
        # device driver nvidia" and the guard below called it DOWN —
        # 2026-09-29 upgrade rehearsal), minus the containerised agent.
        # shellcheck disable=SC2086
        compose_active_services $COMPOSE_FILES $PROFILE_ARGS
        ACTIVE_SVCS="$COMPOSE_OUT"
        GPU_SCALE=""
        GPU_WANTED_SVCS="$ACTIVE_SVCS"   # what the GPU record is judged on
        _nvidia_rc=0
        noo_docker_has_nvidia || _nvidia_rc=$?
        [ "$_nvidia_rc" -ne 2 ] || { ui_close_failed "Docker did not say which runtimes it has: nothing was restarted"; exit 1; }
        if [ "$_nvidia_rc" -ne 0 ]; then
            if printf '%s\n' "$ACTIVE_SVCS" | grep -qx nvidia-exporter; then
                GPU_SCALE="--scale nvidia-exporter=0"
                ACTIVE_SVCS="$(printf '%s\n' "$ACTIVE_SVCS" | grep -vx nvidia-exporter)"
                echo "  (no nvidia container runtime — skipping noo-nvidia-exporter)"
            fi
            GPU_WANTED_SVCS="$ACTIVE_SVCS"
        elif compose_gpu_lost; then
            # As noomesh-start.sh: the exporter could only fail, and nothing
            # below waits for it.
            if printf '%s\n' "$ACTIVE_SVCS" | grep -qx nvidia-exporter; then
                GPU_SCALE="--scale nvidia-exporter=0"
                ACTIVE_SVCS="$(printf '%s\n' "$ACTIVE_SVCS" | grep -vx nvidia-exporter)"
                echo "  (the GPU cannot be read — skipping noo-nvidia-exporter)"
            fi
        fi
        AGENT_SCALE=""
        if printf '%s\n' "$ACTIVE_SVCS" | grep -qx node-agent; then
            AGENT_SCALE="--scale node-agent=0"
            ACTIVE_SVCS="$(printf '%s\n' "$ACTIVE_SVCS" | grep -vx node-agent)"
        fi
        # Held add-on services (GPU, Docker socket, privileged) never start.
        ACTIVE_SVCS="$(addon_drop_held "$ACTIVE_SVCS")"
        # What this restart brings up: the held path's staged up starts
        # nothing outside it (lib-stuck-container.sh).
        NOO_STACK_ACTIVE_SERVICES="$ACTIVE_SVCS"
        restart_require_lock || exit 1
        # Retired services (config/retired-services.txt): remove a stale container of
        # one BEFORE the up, one line each; nothing else is removed (186b step 4).
        compose_remove_retired .
        # A licensed add-on declared off: its containers are removed (data kept),
        # BEFORE the up, so a failing up cannot leave them looping; a core
        # service found stopped afterwards fails the start.
        addons_stop_leftovers addons_stop_disabled || exit 1
        # shellcheck disable=SC2086
        start_inputs_label_for_up || exit 1
        # shellcheck disable=SC2086
        check_bind_sources --no-deps $ACTIVE_SVCS || exit 1
        noo_compose_up_isolating_stuck compose $COMPOSE_FILES $PROFILE_ARGS up -d --no-build --force-recreate $GPU_SCALE $AGENT_SCALE $ADDON_HOLD_SCALE || _up_rc=$?
        compose_record_gpu . all "${_up_rc:-0}" "$GPU_WANTED_SVCS" || :
        if [ "${_up_rc:-0}" -ne 0 ] && [ "${_up_rc:-0}" -ne "$NOO_EXIT_STACK_PARTIAL" ]; then start_inputs_discard_state; exit "$_up_rc"; fi
        start_inputs_commit_state
        # Report, never reap: a container no compose file of this install declares
        # (186b). Exit status unchanged; `--remove-orphans` is not passed to any `up`.
        compose_report_undeclared .
        # The guard only heals services this invocation manages; a Created
        # container outside that set (a stale leftover, or the scaled-out
        # exporter) is removed, not started.
        NOO_CREATED_GUARD_SERVICES="$(printf '%s\n' "$ACTIVE_SVCS" | tr '\n' ' ')" \
            noo_created_guard $(noo_stack_ps_ids)
        # A lean install's Grafana, Loki or Tempo left from a full start goes.
        # One that returns a failure keeps the exit of a restart that left a
        # container out, and stops any other one (lib-stuck-container.sh). The
        # function returns 0 also when docker cannot remove one (it says WARN).
        noo_cleanup_keeping_75 monitoring_remove_when_lean "$ACTIVE_SVCS" || {
            _rc=$?
            ui_close_failed "a leftover monitoring container could not be cleaned up (exit $_rc); the services were restarted"
            exit "$_rc"
        }
        # Exit 75 comes AFTER the add-on stop and its refused-add-on report below.
        [ "${_up_rc:-0}" -eq "$NOO_EXIT_STACK_PARTIAL" ] && _partial_names="${NOO_ISOLATED_SERVICES:-a held service}${NOO_EXCLUDED_SERVICES:+ $NOO_EXCLUDED_SERVICES}"
    else
        # The embedder is recreated on CPU first when it has to be, together
        # with its door: restarting the door alone restarts the embedder a
        # second time. Neither is then in the restart below, nor the exporter
        # when the card is lost.
        _plain_svcs=(); _plain_skip=""
        # shellcheck disable=SC2086
        if compose_embedder_on_cpu; then
            compose_active_services $COMPOSE_FILES $PROFILE_ARGS
            GPU_WANTED_SVCS="$COMPOSE_OUT"
            if printf '%s\n' "$GPU_WANTED_SVCS" | grep -qx "$_EMBED"; then
                if restart_embedder_needs_cpu $COMPOSE_FILES $PROFILE_ARGS; then
                    _plain_skip="$_EMBED $_EMBED_DOOR"
                    restart_recreate_on_cpu "$_EMBED_DOOR" "$_EMBED" || _embed_failed="$_EMBED_DOOR and $_EMBED"
                elif [ -n "$(restart_container_of "$_EMBED" $COMPOSE_FILES $PROFILE_ARGS)" ]; then
                    compose_record_gpu . named 0 "$_EMBED" || :
                fi
            fi
            if compose_gpu_lost && printf '%s\n' "$GPU_WANTED_SVCS" | grep -qx nvidia-exporter; then
                _plain_skip="$_plain_skip nvidia-exporter"
                # Only one that is there was left out: a host without the
                # NVIDIA runtime has none.
                if [ -n "$(restart_container_of nvidia-exporter $COMPOSE_FILES $PROFILE_ARGS)" ]; then
                    echo "  (the GPU cannot be read — skipping noo-nvidia-exporter)"
                    compose_record_gpu . restart 0 nvidia-exporter || :
                fi
            fi
            while IFS= read -r _s; do
                case " $_plain_skip " in *" $_s "*) continue ;; esac
                [ -n "$_s" ] && _plain_svcs+=("$_s")
            done <<EOF_PLAIN
$GPU_WANTED_SVCS
EOF_PLAIN
        fi
        # A container Docker does not answer for would hang `compose restart`
        # as it hung the 2026-11-25 one: it and the services linked to it are
        # left out, everything else is restarted by stage (the data stores
        # and the bus first, each waited for, then the rest by dependency
        # layer), and the launcher exits $NOO_EXIT_STACK_PARTIAL after.
        if [ -n "$NOO_ISOLATED_SERVICES" ]; then
            # shellcheck disable=SC2046,SC2086
            [ ${#_plain_svcs[@]} -gt 0 ] || _plain_svcs=($(docker compose $COMPOSE_FILES $PROFILE_ARGS config --services 2>/dev/null))
            noo_staged_restart ${_plain_svcs[@]+"${_plain_svcs[@]}"} || {
                _rc=$?
                ui_close_failed "compose failed (exit $_rc) restarting the stack"
                exit "$_rc"
            }
            _partial_names="${NOO_ISOLATED_SERVICES}${NOO_EXCLUDED_SERVICES:+ $NOO_EXCLUDED_SERVICES}"
        else
            docker compose $COMPOSE_FILES $PROFILE_ARGS restart ${_plain_svcs[@]+"${_plain_svcs[@]}"} || {
                _rc=$?
                ui_close_failed "compose failed (exit $_rc) restarting the stack"
                exit "$_rc"
            }
        fi
        # shellcheck disable=SC2086
        restart_clear_recorded $COMPOSE_FILES $PROFILE_ARGS
    fi
    # Add-ons refused this start (require_addon_pins): a container left from
    # an earlier start must not keep running. Only services the add-on OWNS
    # are stopped; a core service found stopped afterwards fails the restart.
    addons_stop_leftovers addons_stop_refused || exit 1
else
    ui_phase "Stack"
    # Names resolve against the services compose renders for THIS profile and
    # overlay set; the status table's spelling (evolve) and add-on keys work,
    # an unknown name is a refusal that lists the valid ones.
    # shellcheck disable=SC2086
    if ! VALID_SVCS="$(restart_valid_services $COMPOSE_FILES $PROFILE_ARGS)"; then
        _rc=$?
        ui_close_failed "could not list the compose services"
        compose_report_error "$_rc"
        exit 1
    fi
    # A service named outright that asks for a GPU, the Docker socket or
    # privileged mode is refused; one reached through its add-on's key is
    # left out, said, and the add-on's other services start.
    addon_refuse_held "${SERVICES[@]}" || exit 1
    # A lean install names Grafana, Loki or Tempo: refused with the switch,
    # not "unknown service" (they are out of this profile's projection) and
    # never started (compose would start a service named outright).
    monitoring_refuse_named "$PROFILE_ARGS" "${SERVICES[@]}" || exit 1
    # shellcheck disable=SC2086
    restart_resolve_all "$VALID_SVCS" $COMPOSE_FILES $PROFILE_ARGS -- "${SERVICES[@]}" || exit 1
    SERVICES=("${RESOLVED_SERVICES[@]}")
    _kept=()
    while IFS= read -r _s; do
        [ -n "$_s" ] && _kept+=("$_s")
    done <<EOF_HELD
$(addon_drop_held "$(printf '%s\n' "${SERVICES[@]}")")
EOF_HELD
    SERVICES=(${_kept[@]+"${_kept[@]}"})
    # A named service whose container Docker does not answer for, one linked
    # to it (compose would restart or join it), or one that needs it is named
    # and left out (lib-stuck-container.sh); the rest restart, exit 75 after.
    # shellcheck disable=SC2086
    noo_hold_hung "" compose $COMPOSE_FILES $PROFILE_ARGS || { ui_close_failed "Docker is not answering: nothing was restarted"; exit 1; }
    _dropped=""
    if [ -n "$NOO_ISOLATED_SERVICES" ]; then
        _kept=()
        for _s in "${SERVICES[@]}"; do
            if noo_service_is_left_out "$_s" || noo_depends_on_held "$_s"; then
                _dropped="${_dropped:+$_dropped }$_s"
                ui_warned "not restarting $_s: it is held, linked to a held container, or needs one"
            else
                _kept+=("$_s")
            fi
        done
        SERVICES=(${_kept[@]+"${_kept[@]}"})
        [ ${#SERVICES[@]} -gt 0 ] || exit "$NOO_EXIT_STACK_PARTIAL"
    fi
    if [ ${#SERVICES[@]} -eq 0 ]; then
        ui_close_failed "every service named is held (GPU, Docker socket or privileged): nothing to start"
        exit 1
    fi
    if printf '%s\n' "${SERVICES[@]}" | grep -qx gateway; then
        noo_prepare_gateway_data_dirs $DATA_WARNED_ARG || { echo "aborting: the noo-data volume could not be made as compose declares it (above)" >&2; exit 1; }
    fi
    ui_step "Restarting ${SERVICES[*]}"
    if [ "$FORCE_RECREATE" != true ]; then
        # A plain restart keeps the old image: after `noo addons upgrade` the
        # pin moved but the container did not. Recreate those (--no-deps).
        # shellcheck disable=SC2086
        DRIFTED="$(restart_image_drift $COMPOSE_FILES $PROFILE_ARGS -- "${SERVICES[@]}" | tr '\n' ' ')"
        if [ -n "${DRIFTED// /}" ]; then
            ui_note "pin moved: ${DRIFTED% }still on an older image - recreating instead of restarting"
            FORCE_RECREATE=true
        fi
    fi
    # An embedder made for the GPU is recreated on CPU, and only it: every
    # other service named restarts as usual. Naming its door restarts the
    # embedder too, so then both are recreated.
    _recreated=" "; _restart_svcs=("${SERVICES[@]}")
    # shellcheck disable=SC2086
    if [ "$FORCE_RECREATE" != true ] && printf '%s\n' "${SERVICES[@]}" | grep -qxE "$_EMBED|$_EMBED_DOOR" \
        && restart_embedder_needs_cpu $COMPOSE_FILES $PROFILE_ARGS; then
        _recreated=" $_EMBED "; _both="$_EMBED"
        if printf '%s\n' "${SERVICES[@]}" | grep -qx "$_EMBED_DOOR"; then
            _recreated=" $_EMBED_DOOR $_EMBED "; _both="$_EMBED_DOOR and $_EMBED"
        fi
        # shellcheck disable=SC2086
        restart_recreate_on_cpu $_recreated || _embed_failed="$_both"
        _restart_svcs=()
        for _s in "${SERVICES[@]}"; do
            case "$_recreated" in *" $_s "*) ;; *) _restart_svcs+=("$_s") ;; esac
        done
    fi
    RESTART_RC=0; _gpu_seen=""
    if [ -n "$UNLESS_ON_GPU" ]; then
        # Asked here, under the compose lock: nothing moves it between this
        # answer and the recreate.
        _rc=0
        # shellcheck disable=SC2086
        restart_embedder_on_gpu $COMPOSE_FILES $PROFILE_ARGS || _rc=$?
        case "$_rc" in
            0) ui_close_done "$_EMBED runs with the GPU: left as it is"; exit 0 ;;
            2) ui_close_failed "Docker did not answer about $_EMBED: nothing was restarted"; exit 1 ;;
        esac
    fi
    if [ "$FORCE_RECREATE" = true ]; then
        # --no-deps: "restart THESE" must not recreate half the stack via
        # depends_on; --no-build: a restart never compiles anything.
        restart_require_lock || exit 1
        start_inputs_label_for_up "${SERVICES[@]}" || exit 1
        check_bind_sources --no-deps "${SERVICES[@]}" || exit 1
        docker compose $COMPOSE_FILES $PROFILE_ARGS up -d --no-build --no-deps --force-recreate "${SERVICES[@]}" || RESTART_RC=$?
        if [ "$RESTART_RC" -eq 0 ]; then start_inputs_commit_state; else start_inputs_discard_state; fi
        if [ "$RESTART_RC" -eq 0 ]; then
            NOO_CREATED_GUARD_SERVICES="${SERVICES[*]}" \
                noo_created_guard $(noo_stack_ps_ids "${SERVICES[@]}")
        fi
    else
        # A named service with NO container: `compose restart` does nothing
        # for it and exits 0. Create it (--no-deps, as a recreate would);
        # restart the rest.
        # shellcheck disable=SC2086
        MISSING="$(restart_missing $COMPOSE_FILES $PROFILE_ARGS -- ${_restart_svcs[@]+"${_restart_svcs[@]}"} | tr '\n' ' ')"
        _gpu_seen="$MISSING"
        _present=()
        for _s in ${_restart_svcs[@]+"${_restart_svcs[@]}"}; do
            case " $MISSING " in *" $_s "*) ;; *) _present+=("$_s") ;; esac
        done
        if [ -n "${MISSING// /}" ]; then
            ui_note "no container for ${MISSING% } - creating it (up -d --no-deps)"
            restart_require_lock || exit 1
            # shellcheck disable=SC2086
            start_inputs_label_for_up $MISSING || exit 1
            # shellcheck disable=SC2086
            check_bind_sources --no-deps $MISSING || exit 1
            # shellcheck disable=SC2086
            docker compose $COMPOSE_FILES $PROFILE_ARGS up -d --no-build --no-deps $MISSING || RESTART_RC=$?
            if [ "$RESTART_RC" -eq 0 ]; then start_inputs_commit_state; else start_inputs_discard_state; fi
            if [ "$RESTART_RC" -eq 0 ]; then
                # shellcheck disable=SC2086
                NOO_CREATED_GUARD_SERVICES="${MISSING% }" \
                    noo_created_guard $(noo_stack_ps_ids $MISSING)
            fi
        fi
        if [ "$RESTART_RC" -eq 0 ] && [ ${#_present[@]} -gt 0 ]; then
            docker compose $COMPOSE_FILES $PROFILE_ARGS restart "${_present[@]}" || RESTART_RC=$?
        fi
    fi
    if [ "$RESTART_RC" -ne 0 ]; then
        ui_close_failed "compose failed (exit $RESTART_RC) restarting ${SERVICES[*]}"
        echo "       valid services: $(printf '%s\n' "$VALID_SVCS" | tr '\n' ' ')" >&2
        exit "$RESTART_RC"
    fi
    # Compose exiting 0 is not "restarted": every service named must be
    # running now (a one-shot: running or completed), or the restart failed
    # and says which.
    # An embedder whose recreate failed is already said, and fails the run below.
    _want_up=("${SERVICES[@]}")
    [ -z "$_embed_failed" ] || _want_up=(${_restart_svcs[@]+"${_restart_svcs[@]}"})
    # shellcheck disable=SC2086
    NOT_RUNNING="$(restart_not_running $COMPOSE_FILES $PROFILE_ARGS -- ${_want_up[@]+"${_want_up[@]}"} | tr '\n' ' ')"
    if [ -n "${NOT_RUNNING// /}" ]; then
        ui_close_failed "not running after the restart: ${NOT_RUNNING% }"
        ui_note "see why: noo stack status, then the service's logs" >&2
        exit 1
    fi
    # The record follows what was created here, and an embedder that is on CPU
    # already; any other container restarted as it was.
    if [ "$FORCE_RECREATE" = true ]; then
        _gpu_seen="${SERVICES[*]}"
    elif [ -z "$_embed_failed" ] && printf '%s\n' "${SERVICES[@]}" | grep -qx "$_EMBED" && compose_embedder_on_cpu; then
        _gpu_seen="$_gpu_seen $_EMBED"
    fi
    [ -z "${_gpu_seen// /}" ] || compose_record_gpu . named 0 "$_gpu_seen" || :
    # shellcheck disable=SC2086
    restart_clear_recorded $COMPOSE_FILES $PROFILE_ARGS
fi

if [ -n "$_embed_failed" ]; then
    _except="${_dropped:-}${_partial_names:-}"
    ui_close_failed "$_embed_failed could not be recreated on CPU (above); the other services were restarted${_except:+, except the held $_except}"
    if [ -n "${NOO_ADDONS_REFUSED:-}" ]; then
        ui_warned "add-on(s) ${NOO_ADDONS_REFUSED//,/, } were refused: NOT running"
        addons_report_refused
    fi
    ui_note "see why: noo stack status, then the service's logs" >&2
    exit 1
fi
if [ -n "${_dropped:-}${_partial_names:-}" ]; then
    # Held or linked to a held container (lib-stuck-container.sh): said last,
    # after the add-on report, then exit 75 ("up except ...").
    ui_close_warned "Restarted WITHOUT ${_dropped:-}${_partial_names:-}: held, or linked to a held container; NOT running"
    if [ -n "${NOO_ADDONS_REFUSED:-}" ]; then
        ui_warned "add-on(s) ${NOO_ADDONS_REFUSED//,/, } were refused: NOT running"
        addons_report_refused
    fi
    exit "$NOO_EXIT_STACK_PARTIAL"
fi
if [ -n "${NOO_ADDONS_REFUSED:-}" ]; then
    # Never a plain "restarted": the outcome names what did NOT start.
    ui_close_warned "Services restarted WITHOUT add-on(s) ${NOO_ADDONS_REFUSED//,/, }: refused, NOT running"
    addons_report_refused
else
    ui_close_done "Services restarted"
fi
ui_note "noo stack status shows the containers"
