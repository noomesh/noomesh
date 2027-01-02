#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

# noo-apply — the ROOT applier for signed bundles.
#
# Installed to /usr/local/bin/noo-apply (root:root 0755) by prep-host.sh.
# Its one caller is noo-fetch (noo-fetch.timer, root — the unit has no
# User=), which collects this node's staged bundle over the pull rail,
# decrypts it with the birth key, and hands the tar here. There is no
# sudoers drop-in and no SSH entry point: the noo-gate forced-command lane
# that used to reach this over `sudo -n` was retired 2026-09-05, and its
# `authorized-keys` payload kind was removed from this applier 2026-09-27.
# What makes a root applier safe is what it refuses:
#
#   NOTHING APPLIES UNLESS THE MANIFEST IS SIGNED BY THE FLEET SIGNING KEY
#   (or, for a signing-key ROLLOVER only, by the cluster CA).
#
# The transport authenticates nothing about content; the signature does.
# Whoever can put a file in front of this applier — a compromised rail, a
# stolen controller credential — installs nothing: forging a payload
# requires the signing key, which lives with noo-cli on the controller and
# never transits. CA ROTATION works because the transition bundle carrying the NEW
# ca.crt is signed with the OLD CA key — verified against the ca.crt this
# node already trusts. That is cross-signed rotation, not
# trust-on-first-use.
#
# Bundle format v2 (tar, produced by `noo security pki push-nodes`):
#   manifest        "#noo-bundle 2", "#node <id>", "#issued <unix>", then
#                   lines: "<sha256>  <kind>", kinds from the fixed set below
#   manifest.sig    openssl dgst -sha256 -sign <ca.key> over manifest
#   files/<kind>    the payload files themselves
#
# The header is what makes a bundle ADDRESSED. A v1 manifest was signed but
# anonymous and undated, so a valid bundle was valid anywhere, forever:
# a cert bundle intercepted on its way to node A carries A's node.key, and
# applying it to node B handed B A's private key and its identity -- which
# now decides what B may command (node-agent internal/auth/principal.go).
# The same gap let a months-old bundle be replayed to put a rotated cert or
# a superseded agent-env back on a node. `teardown` already carried its own
# node name for this reason; v2 gives every kind the same protection, and
# the freshness stamp closes the replay-in-time half.
#
# v1 kinds: ca.crt, node.crt, node.key. Unknown kinds are an ERROR, not a
# skip — a bundle from a newer controller must fail loudly, or "applied"
# would mean different things on different nodes.
set -eu

# ── Refusal names ──────────────────────────────────────────────────────────
# Every refusal below sets NOO_REFUSAL=<name> right before it exits (or
# returns to a caller that exits with its code). The exit trap then prints ONE
# last line, `noo-apply: refusal=<name> (exit N)`, when the name's code is the
# code this applier exits with; noo-fetch sends the name with its apply report
# and the CLI picks the remedy by it. Exit codes and messages are unchanged: a
# name only says which remedy a code needs. The line never says REFUSED (the
# rehearsal and the upgrade cell count those lines) and never carries a bare
# `(NN)` (cluster_verify cuts the release-check line there). The names with
# their words live in noo-cli (provision.rs REFUSALS);
# tests/test_apply_refusal_table.py holds the two tables equal. The names the
# fetcher sets (gzip, decrypt) are listed here too: one table for both.
# BEGIN refusal_table
refusal_code() {  # $1 = refusal name -> its exit code; nothing for an unknown name
    case "$1" in
        bundle_shape) echo 65 ;;
        manifest_file_mismatch) echo 65 ;;
        payload_control_bytes) echo 65 ;;
        bundle_empty) echo 65 ;;
        script_payload_invalid) echo 65 ;;
        binary_not_elf) echo 65 ;;
        applier_downgrade) echo 65 ;;
        hostd_downgrade) echo 65 ;;
        env_shape) echo 65 ;;
        unit_shape) echo 65 ;;
        vendor_cli_invalid) echo 65 ;;
        service_leaf_invalid) echo 65 ;;
        service_leaf_untrusted) echo 65 ;;
        node_payload_invalid) echo 65 ;;
        cli_user_invalid) echo 65 ;;
        secret_pointer_multiline) echo 65 ;;
        hostd_install_failed) echo 65 ;;
        restart_backends_invalid) echo 65 ;;
        bundle_decrypt_failed) echo 65 ;;
        tool_missing) echo 69 ;;
        bundle_gzip_failed) echo 69 ;;
        merge_lost_node_id) echo 70 ;;
        node_write_failed) echo 73 ;;
        cli_install_failed) echo 73 ;;
        bundle_decrypt_io) echo 73 ;;
        payload_checksum) echo 74 ;;
        release_unlisted) echo 75 ;;
        release_list_invalid) echo 75 ;;
        release_verifier_missing) echo 75 ;;
        node_ahead_of_controller) echo 75 ;;
        applier_too_old) echo 76 ;;
        payload_for_other_node) echo 76 ;;
        signature_invalid) echo 77 ;;
        ca_signed_lane_retired) echo 77 ;;
        ca_rollover_overreach) echo 77 ;;
        rollover_not_countersigned) echo 77 ;;
        bundle_unaddressed) echo 77 ;;
        bundle_for_other_node) echo 77 ;;
        bundle_undated) echo 77 ;;
        bundle_stale) echo 77 ;;
        bundle_from_future) echo 77 ;;
        not_enrolled) echo 78 ;;
        birth_key_unreadable) echo 78 ;;
    esac
}
# END refusal_table
NOO_REFUSAL=""
WORK=""
KEYS=""
noo_apply_on_exit() {
    _oe=$?
    if [ "$_oe" -gt 1 ] && [ -n "$NOO_REFUSAL" ] && [ "$(refusal_code "$NOO_REFUSAL")" = "$_oe" ]; then
        echo "noo-apply: refusal=$NOO_REFUSAL (exit $_oe)" >&2
        logger -t noo-apply "refusal=$NOO_REFUSAL (exit $_oe)" 2>/dev/null || true
    fi
    # Empty until mktemp below ran: never an rm of an empty path.
    [ -z "$WORK" ] || rm -rf "$WORK"
    [ -z "$KEYS" ] || rm -rf "$KEYS"
    return "$_oe"
}
trap noo_apply_on_exit EXIT

BUNDLE="${1:?usage: noo-apply <bundle.tar>}"

# The generation of this applier (/A2). §1b refuses to replace
# this applier with one of a LOWER generation: an older applier still has the
# CA-signed lane open by default, so a signed bundle carrying one would
# re-open the lane this applier retired. Bump it when a retirement must not
# be undone by a downgrade.
#   1  the CA-signed lane retired.
#   2  i908: root code installs only if the RELEASE key listed it (§1c). An
#      applier of generation 1 has no §1c, so installing one would let a
#      signing-key holder install any root code again.
NOO_APPLY_GENERATION=2

# VERIFY-ONLY (tests): run every check, install nothing, exit 0 before the
# first write. Only in this mode may the anchor paths be redirected and the
# root check be skipped — a mode that installs nothing gains nothing from
# either. tests/test_apply_full_harness.py drives the real applier this way.
VERIFY_ONLY="${NOO_APPLY_VERIFY_ONLY:-0}"
if [ "$VERIFY_ONLY" = 1 ]; then
    PKI="${NOO_APPLY_PKI:-/etc/noo/pki}"
    NODE_ENV="${NOO_APPLY_NODE_ENV:-/etc/noo-node-agent.env}"
    SELF="${NOO_APPLY_SELF:-/usr/local/bin/noo-apply}"
    RELEASE_FLOOR="${NOO_APPLY_RELEASE_FLOOR:-/etc/noo/release-floor}"
else
    PKI=/etc/noo/pki
    NODE_ENV=/etc/noo-node-agent.env
    SELF=/usr/local/bin/noo-apply
    RELEASE_FLOOR=/etc/noo/release-floor
    [ "$(id -u)" = 0 ] || { echo "noo-apply: must run as root (noo-fetch runs it from its root timer)" >&2; exit 1; }
fi
CA="$PKI/ca.crt"
[ -f "$CA" ] || { echo "noo-apply: no trusted CA at $CA — enroll this node first" >&2; NOO_REFUSAL=not_enrolled; exit 78; }

# i1182a: svc-tei.crt and svc-tei.key stay in the list below for one release after TEI's removal, ACCEPTED
# so a bundle from a 0.6.29 controller still applies, and NOT installed (no `tei` in the leaf install loop).
# Drop the two kinds in 0.6.31.
KNOWN_KINDS="ca.crt node.crt node.key agent-env agent-unit agent-binary teardown applier hostd-binary restart-backends host-telemetry cli-binary cli-user fetcher nats-creds fleet-secrets signing-pub harness-binary harness-env harness-unit svc-vllm.crt svc-vllm.key svc-llamacpp.crt svc-llamacpp.key svc-ollama.crt svc-ollama.key svc-tei.crt svc-tei.key svc-reranker.crt svc-reranker.key vendor-cli vendor-cli-manifest vendor-cli-2 vendor-cli-2-manifest vendor-cli-3 vendor-cli-3-manifest release-sums release-sums.sig release-version release-lock release-lock.sig netns-unit"

# An add-on's node workload door leaf travels as svc-addon-<addon>-<workload>
# .crt|.key. The set is open (one pair per enabled add-on workload), so it is
# judged by SHAPE here, not listed in KNOWN_KINDS: the stem after `svc-` is
# `addon-` plus a name matching ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$, at most 57
# characters in all (addon + `-` + workload <= 51). No `/`, no `.`, no
# uppercase, no leading or trailing `-`. Mirrors node_leaves::addon_door_name_ok
# and sign-bundle.sh; tests/test_addon_door_leaves_on_the_rail.py pins both.
# BEGIN addon_leaf_kind
addon_leaf_kind_ok() {  # $1 = bundle kind; 0 only for a well-formed svc-addon-*.crt|.key
    case "$1" in
        svc-addon-*.crt) _alk="${1%.crt}" ;;
        svc-addon-*.key) _alk="${1%.key}" ;;
        *) return 1 ;;
    esac
    _alk="${_alk#svc-}"
    [ "${#_alk}" -gt 6 ] && [ "${#_alk}" -le 57 ] || return 1
    case "$_alk" in *[!a-z0-9-]*|-*|*-|addon--*) return 1 ;; esac
    return 0
}
# END addon_leaf_kind

# ── 0. The tar's SHAPE, before a single byte is extracted ────
# This applier runs as root and writes into the extraction directory. A
# symlink or hardlink member would turn one of those writes (or a later
# member) into a write anywhere on the box — the review reproduced one
# overwriting signing.pub. So the member list is judged first: regular files
# and the one `files/` directory only, names from a fixed set, no duplicates.
# Kinds under files/ are judged by charset here, not against KNOWN_KINDS: a
# NEWER bundle must still reach §1b, which installs the applier that knows
# them.
# BEGIN bundle_tar_shape
_bundle_member_bad() {  # $1 = name, $2 = type char; prints the reason, or nothing
    case "$2" in
        -)
            case "$1" in
                manifest|manifest.sig|manifest.xsig.[0-9]|manifest.xsig.[0-9][0-9]) return 0 ;;
                files/*)
                    _k="${1#files/}"
                    case "$_k" in ''|.*|*[!a-z0-9.-]*) echo "$1" ;; esac
                    return 0 ;;
                *) echo "$1"; return 0 ;;
            esac ;;
        d)
            case "$1" in files|files/) return 0 ;; *) echo "$1 (directory)"; return 0 ;; esac ;;
        *) echo "$1 (type '$2': not a regular file)"; return 0 ;;
    esac
}
bundle_tar_ok() {  # $1 = tar path; 0 or 65 with the reason
    _names="$(LC_ALL=C tar -tf "$1" 2>/dev/null)" || { echo "noo-apply: REFUSED — the bundle is not a readable tar" >&2; NOO_REFUSAL=bundle_shape; return 65; }
    _types="$(LC_ALL=C tar -tvf "$1" 2>/dev/null | cut -c1)" || { echo "noo-apply: REFUSED — the bundle is not a readable tar" >&2; NOO_REFUSAL=bundle_shape; return 65; }
    _typesf="$(mktemp)"; printf '%s\n' "$_types" > "$_typesf"
    [ "$(printf '%s\n' "$_names" | wc -l)" = "$(printf '%s\n' "$_types" | wc -l)" ] \
        || { echo "noo-apply: REFUSED — the bundle's member list does not parse (a name with a line break?)" >&2; NOO_REFUSAL=bundle_shape; return 65; }
    _dups="$(printf '%s\n' "$_names" | sed 's#/$##' | sort | uniq -d | head -1)"
    [ -z "$_dups" ] || { echo "noo-apply: REFUSED — the bundle carries '$_dups' twice" >&2; NOO_REFUSAL=bundle_shape; return 65; }
    _bad=""
    while read -r _n _t; do
        _why="$(_bundle_member_bad "$_n" "$_t")"
        if [ -n "$_why" ]; then _bad="$_why"; break; fi
    done <<EOF_MEMBERS
$(printf '%s\n' "$_names" | paste -d' ' - "$_typesf")
EOF_MEMBERS
    rm -f "$_typesf"
    [ -z "$_bad" ] || { echo "noo-apply: REFUSED — bundle member '$_bad' is not one a bundle may carry" >&2; NOO_REFUSAL=bundle_shape; return 65; }
    return 0
}
# END bundle_tar_shape
bundle_tar_ok "$BUNDLE" || { logger -t noo-apply "REFUSED bundle: tar shape" 2>/dev/null || true; exit 65; }

WORK="$(mktemp -d)"
# The CA's public key is derived OUTSIDE the extraction directory: nothing
# the bundle carried can name or shadow it.
KEYS="$(mktemp -d)"
chmod 700 "$WORK" "$KEYS"
tar --no-same-owner --no-same-permissions -xf "$BUNDLE" -C "$WORK"
# Belt and braces after the list check: only regular files and the files/
# directory exist in what was extracted.
if [ -n "$(find "$WORK" -mindepth 1 \( ! -type f ! -type d \) -print -quit)" ] \
   || [ -n "$(find "$WORK" -mindepth 1 -type d ! -path "$WORK/files" -print -quit)" ]; then
    echo "noo-apply: REFUSED — the extracted bundle holds something other than regular files" >&2; NOO_REFUSAL=bundle_shape; exit 65
fi
[ -f "$WORK/manifest" ] && [ -f "$WORK/manifest.sig" ] || {
    echo "noo-apply: bundle lacks manifest/manifest.sig" >&2; NOO_REFUSAL=bundle_shape; exit 65
}

# ── 1. Signature: the whole trust decision ─────────────────────────────────
#
# §3f R26 — the fleet SIGNING key, not the CA key. an earlier changed (phase A)
# narrowed what is left of the CA's power to deliver code.
#
# Bundles used to be signed with the cluster CA private key, so one key both
# issued every mTLS identity and delivered root code to every box. They are
# split: `signing.pub` (delivered in a bundle) verifies bundles; the CA
# verifies exactly one thing, the ROLLOVER bundle that installs or replaces
# `signing.pub`.
#
# Two arms, and nothing else:
#   1. signing.pub, if this node has one. The normal path.
#   2. the CA, ONLY for a bundle that carries a signing-pub payload — a
#      rollover — and only when either
#        a. this node holds no signing.pub yet (first adoption: the CA is the
#           one anchor it has), or
#        b. the bundle is COUNTERSIGNED by the signing key this node already
#           holds (`manifest.xsig*`, written by the controller with every
#           signing key it has retained). A stolen CA key alone can therefore
#           no longer replace the key that authorises code on an adopted node.
#
# RETIRED (, 2026-10-10): the third arm — "the CA,
# unconditionally", the compatibility window behind NOO_APPLY_ACCEPT_CA_SIGNED
# (default open). A CA-signed bundle that is not a rollover is refused (77),
# loudly, whatever that variable says. The fleet had shown 0 uses of it.
# BEGIN signature_lane
# bundle_signature_lane PKI WORK — sets SIG_VIA or exits 77 with the reason.
bundle_signature_lane() {
    _pki="$1"; _work="$2"; _keys="$3"
    SIGNPUB="$_pki/signing.pub"
    # Outside $_work: a bundle member can never be the file this writes.
    openssl x509 -pubkey -noout -in "$_pki/ca.crt" > "$_keys/ca.pub"
    # Which kinds the SIGNED manifest names — never which files happen to be
    # on disk (an unlisted file is refused in §2, but the trust decision must
    # not depend on that ordering).
    _kinds="$(awk '!/^#/ && NF >= 2 {print $2}' "$_work/manifest" | sort | tr '\n' ' ')"
    _sig_ok() {  # $1 = pubkey PEM path, $2 = signature file (default manifest.sig)
        openssl dgst -sha256 -verify "$1" \
            -signature "${2:-$_work/manifest.sig}" "$_work/manifest" >/dev/null 2>&1
    }
    if [ -n "${NOO_APPLY_ACCEPT_CA_SIGNED:-}" ]; then
        echo "noo-apply: NOO_APPLY_ACCEPT_CA_SIGNED is retired and ignored — the CA-signed lane no longer exists" >&2
    fi
    SIG_VIA=""
    if [ -f "$SIGNPUB" ] && _sig_ok "$SIGNPUB"; then
        SIG_VIA="signing-key"
        return 0
    fi
    if [ "$_kinds" = "signing-pub " ] && _sig_ok "$_keys/ca.pub"; then
        if [ ! -f "$SIGNPUB" ]; then
            SIG_VIA="ca-rollover"
            return 0
        fi
        for _x in "$_work"/manifest.xsig*; do
            [ -f "$_x" ] || continue
            if _sig_ok "$SIGNPUB" "$_x"; then
                SIG_VIA="ca-rollover-countersigned"
                return 0
            fi
        done
        echo "noo-apply: REFUSED — a CA-signed signing-key rollover that the signing key this node already holds ($SIGNPUB) did not countersign" >&2
        echo "noo-apply: the CA key alone may not replace an adopted signing key. Re-run 'noo security pki rotate-signing-key' from a controller that still holds the previous signing key; if it is lost, re-enroll this node." >&2
        logger -t noo-apply "REFUSED bundle: CA-signed rollover without a countersignature from the installed signing key" 2>/dev/null || true
        NOO_REFUSAL=rollover_not_countersigned; exit 77
    fi
    if _sig_ok "$_keys/ca.pub" && case " $_kinds" in *" signing-pub "*) true ;; *) false ;; esac; then
        echo "noo-apply: REFUSED — a CA-signed bundle may carry signing-pub and NOTHING else (it carries: $_kinds)" >&2
        echo "noo-apply: the CA key delivers a public key, never code. Deliver the key alone ('noo security pki rotate-signing-key <node> --deliver-only'), then everything else signed by the signing key." >&2
        logger -t noo-apply "REFUSED bundle: CA-signed rollover carrying more than signing-pub" 2>/dev/null || true
        NOO_REFUSAL=ca_rollover_overreach; exit 77
    fi
    if _sig_ok "$_keys/ca.pub"; then
        echo "noo-apply: REFUSED — this bundle is signed by the cluster CA, not the fleet signing key, and it is not a signing-key rollover" >&2
        echo "noo-apply: the CA-signed apply lane is retired. On the controller: 'noo security pki rotate-signing-key --deliver-only', then 'noo cluster provision <node> --wait'." >&2
        logger -t noo-apply "REFUSED bundle: CA-signed lane retired (verified-by would have been ca-legacy)" 2>/dev/null || true
        NOO_REFUSAL=ca_signed_lane_retired; exit 77
    fi
    if [ -f "$SIGNPUB" ]; then
        echo "noo-apply: manifest signature verifies against NEITHER $SIGNPUB nor $_pki/ca.crt — refusing" >&2
    else
        echo "noo-apply: manifest signature does NOT verify against $_pki/ca.crt — refusing" >&2
    fi
    logger -t noo-apply "REFUSED bundle: bad signature" 2>/dev/null || true
    NOO_REFUSAL=signature_invalid; exit 77
}
# END signature_lane
# The manifest's SHAPE, one parser for every reader below (awk, `read`, the
# header seds): header lines exactly as the builders write them, payload lines
# exactly `<64 hex><two spaces><kind>`, anchored at column 1, nothing else.
# A line any reader could split differently is refused before any is read.
# BEGIN manifest_shape
manifest_ok() {  # $1 = manifest path
    if LC_ALL=C grep -vqE '^(#noo-bundle 2|#node [A-Za-z0-9._-]{1,64}|#issued [0-9]{1,12}|[0-9a-f]{64}  [a-z0-9][a-z0-9.-]{0,63})$' "$1"; then
        echo "noo-apply: REFUSED — the manifest has a line that is not a header or '<sha256>  <kind>'" >&2
        NOO_REFUSAL=bundle_shape; return 65
    fi
    LC_ALL=C tr -d '\r\000' < "$1" | cmp -s - "$1" || { echo "noo-apply: REFUSED — the manifest carries a CR or NUL" >&2; NOO_REFUSAL=bundle_shape; return 65; }
    return 0
}
# END manifest_shape
manifest_ok "$WORK/manifest" || { logger -t noo-apply "REFUSED bundle: manifest shape" 2>/dev/null || true; exit 65; }
bundle_signature_lane "$PKI" "$WORK" "$KEYS"

# ── 1a. Header: who this bundle is for, and when it was made ───────────────
# Read AFTER the signature, never before: an unsigned header is just an
# attacker's opinion. Everything below is covered by the signature that
# just verified.
BUNDLE_VER="$(sed -n 's/^#noo-bundle *//p' "$WORK/manifest" | head -1)"
BUNDLE_NODE="$(sed -n 's/^#node *//p' "$WORK/manifest" | head -1)"
BUNDLE_ISSUED="$(sed -n 's/^#issued *//p' "$WORK/manifest" | head -1)"

if [ -z "$BUNDLE_VER" ]; then
    echo "noo-apply: this bundle has no #noo-bundle header — it was built by a controller from before bundles were addressed to a node." >&2
    echo "noo-apply: a bundle that names no node and no date can be replayed onto any node at any time, so this applier refuses it. Re-push from a current controller." >&2
    logger -t noo-apply "REFUSED bundle: v1 (unaddressed) manifest" 2>/dev/null || true
    NOO_REFUSAL=bundle_unaddressed; exit 77
fi

# The node this box already knows itself to be. NOT the bundle's own
# agent-env: in a re-targeting attack the bundle carries the victim's
# agent-env too, so believing it would make the check agree with itself.
# An enrolled node has one of these; a first install has neither, and then
# the bundle IS the enrollment and there is nothing to disagree with.
INSTALLED_ID="$(grep -E '^NODE_ID=' "$NODE_ENV" 2>/dev/null | cut -d= -f2- || true)"
if [ -n "$INSTALLED_ID" ] && [ "$BUNDLE_NODE" != "$INSTALLED_ID" ]; then
    echo "noo-apply: this bundle is addressed to '$BUNDLE_NODE' but this node is '$INSTALLED_ID' — refusing" >&2
    echo "noo-apply: applying it would install another node's identity here. If this node was genuinely renamed, re-enroll it rather than replaying a bundle." >&2
    logger -t noo-apply "REFUSED bundle: addressed to $BUNDLE_NODE, this node is $INSTALLED_ID" 2>/dev/null || true
    NOO_REFUSAL=bundle_for_other_node; exit 77
fi
if [ -z "$INSTALLED_ID" ]; then
    echo "noo-apply: no installed node identity yet — treating this as the first install for '$BUNDLE_NODE'"
fi

# Freshness. A signed bundle stays cryptographically valid forever, so
# without a clock the CA signature alone cannot distinguish "the controller
# is pushing this now" from "someone kept a copy". The window is generous
# because bundles are applied within seconds of being built; a node whose
# clock is badly wrong will say so here rather than fail somewhere stranger.
MAX_AGE="${NOO_APPLY_MAX_AGE:-86400}"
case "$MAX_AGE" in ''|*[!0-9]*) MAX_AGE=86400 ;; esac
NOW="$(date -u +%s)"
if [ -z "$BUNDLE_ISSUED" ]; then
    echo "noo-apply: bundle header carries no #issued stamp — refusing" >&2
    NOO_REFUSAL=bundle_undated; exit 77
fi
# Digits only, and few of them, BEFORE any arithmetic: bash evaluates a
# variable's text inside $(( )), so a header of `NOW[$(cmd)]` would run a
# command as root ( second review, H1). The manifest shape check
# above already pins this; this is the guard at the point of use.
if ! printf '%s' "$BUNDLE_ISSUED" | grep -qE '^[0-9]{1,12}$'; then
    echo "noo-apply: REFUSED — the #issued stamp is not a plain number" >&2
    logger -t noo-apply "REFUSED bundle: non-numeric #issued" 2>/dev/null || true
    NOO_REFUSAL=bundle_undated; exit 77
fi
AGE=$(( NOW - BUNDLE_ISSUED ))
if [ "$AGE" -gt "$MAX_AGE" ]; then
    echo "noo-apply: this bundle was signed ${AGE}s ago, past the ${MAX_AGE}s freshness window — refusing a replay" >&2
    echo "noo-apply: if this is a legitimate late apply, re-push from the controller; if this node's clock is wrong, fix the clock first." >&2
    logger -t noo-apply "REFUSED bundle: stale by ${AGE}s" 2>/dev/null || true
    NOO_REFUSAL=bundle_stale; exit 77
fi
if [ "$AGE" -lt -300 ]; then
    echo "noo-apply: this bundle claims to be signed $(( -AGE ))s in the future — this node's clock or the controller's is wrong; refusing" >&2
    NOO_REFUSAL=bundle_from_future; exit 77
fi

# ── 1c. Release check (i908): root code installs only if the RELEASE listed it
#
# signing.key decides what a node APPLIES; it does not decide what root code
# the node RUNS. Every root-run payload must be listed, by sha256, in a list
# the RELEASE key signed (Ed25519; its seed lives in the release pipeline and
# an off-repo operator copy, never on a controller):
#   applier         noo-apply.sh              the CLI release's sha256sums.txt
#   fetcher         noo-fetch.sh              (same)
#   hostd-binary    noo-hostd-<linux target>  (same)
#   harness-binary  noo-gateway-<linux target> (same)
#   agent-binary    `# node-agent-sha256 linux/<arch> <sha>` in the stack's
#                   signed stack-<tag>.lock (the binary in the node-agent image)
# The bundle carries the lists: release-sums + release-sums.sig, release-version
# (the text whose sha256 is the list's noo-release-version row) and, with an
# agent, release-lock + release-lock.sig. cli-binary on Linux installs into the
# user's ~/.local/bin as the user, so it is not root code and is not checked.
#
# signing-pub: a cluster's own key, never a release artifact, so it cannot be
# listed. What gates it: the verifying keys below are compiled into THIS file
# (itself release-checked as `applier`), and nothing a bundle installs —
# signing.pub, ca.crt — feeds this check. A re-key therefore changes who can
# stage config, never which root code this node accepts; and a bundle that
# carries signing-pub is judged here like any other (no rollover lane skips
# §1c), so a re-key cannot carry unlisted root code in with it.
#
# The floor, one step back (operator 2026-11-17): a node accepts the release
# list of the current FINAL it applied and of the previous final, nothing
# older, so a genuine but superseded release cannot be replayed while a bad
# release can still be rolled back once. An rc is accepted when it is an rc of
# the current or a later release. The record is $RELEASE_FLOOR, root-owned:
# the last two finals applied (`release-final`, `release-prev`, and the same
# for `stack`), written at the end of a successful apply (release_floor_write).
# The oldest accepted release never goes down; an rc never moves the record.
#
# The signature: OpenSSL 3 (`pkeyutl -rawin`) where the node has it; else the
# stdlib-only Ed25519 check below in python3 (a node on OpenSSL 1.1.1). It is
# part of this file, so the applier's own release row covers it. Neither:
# refused, saying the node needs OpenSSL 3 or python3.
#
# There is no dev path: a payload not in a published release or rc is refused,
# exit 75, with one line naming the kind, its sha256 and the remedy.
# BEGIN release_check
# Current key first: the same list as noo-cli/src/release_sig.rs
# RELEASE_PUBKEYS_HEX (tests/test_apply_release_check.py holds them equal).
RELEASE_PUBKEYS_HEX="13be2244d5b91b1d5c29dfffd94a3817cb774c906785cf700e10a86d7be62d43"
# Only the verify-only mode, which installs nothing and exits before the first
# write, may point the check at a test key. A real apply never reads it.
if [ "$VERIFY_ONLY" = 1 ] && [ -n "${NOO_APPLY_RELEASE_PUBKEYS_HEX:-}" ]; then
    RELEASE_PUBKEYS_HEX="$NOO_APPLY_RELEASE_PUBKEYS_HEX"
fi
# The root-run kinds held to release-sums (agent-binary: to the stack lock).
RELEASE_LISTED_KINDS="applier fetcher hostd-binary harness-binary"
RELEASE_REMEDY="roll to a published release or rc (on the controller: noo upgrade --all)"

release_asset_re() {  # $1 = kind -> ERE the release asset name must match
    case "$1" in
        applier) echo '^noo-apply\.sh$' ;;
        fetcher) echo '^noo-fetch\.sh$' ;;
        hostd-binary) echo '^noo-hostd-[a-z0-9_]+-unknown-linux-(gnu|musl)$' ;;
        harness-binary) echo '^noo-gateway-[a-z0-9_]+-unknown-linux-(gnu|musl)$' ;;
        *) echo '^$' ;;
    esac
}

release_refuse() {  # $1 = what, $2 = why — one line, exit 75
    echo "noo-apply: REFUSED $1 — $2; $RELEASE_REMEDY (75)" >&2
    logger -t noo-apply "REFUSED release check: $1 — $2" 2>/dev/null || true
    exit 75
}

# OpenSSL 3 verifies a raw Ed25519 signature (`pkeyutl -rawin`); 1.1.1 cannot.
release_openssl_ok() { openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; }

# The fallback verifier: Ed25519 (RFC 8032 §5.1.7) on the Python standard
# library alone, as scripts/verify-release-signature.py does it (a test holds
# the two to the same answers). argv: DATA-FILE SIG-BASE64URL KEY-HEX...;
# exit 0 when one key verifies.
RELEASE_PY_ED25519="$(cat <<'PY'
import base64, hashlib, sys
P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
L = 2**252 + 27742317777372353535851937790883648493
def recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x
def add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    e = 2 * p[2] * q[2] % P
    return ((b - a) * (e - c) % P, (e + c) * (b + a) % P, (e - c) * (e + c) % P, (b - a) * (b + a) % P)
def mul(s, p):
    acc = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            acc = add(acc, p)
        p = add(p, p)
        s >>= 1
    return acc
GY = 4 * pow(5, P - 2, P) % P
GX = recover_x(GY, 0)
G = (GX, GY, 1, GX * GY % P)
def point(raw):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    x = recover_x(y & ((1 << 255) - 1), y >> 255)
    return None if x is None else (x, y & ((1 << 255) - 1), 1, x * (y & ((1 << 255) - 1)) % P)
def verify(pub, sig, msg):
    a = point(pub)
    if a is None or len(sig) != 64:
        return False
    r = point(sig[:32])
    if r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    lhs = mul(s, G)
    rhs = add(r, mul(h, a))
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % P == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % P == 0
msg = open(sys.argv[1], "rb").read()
sig = base64.urlsafe_b64decode(sys.argv[2] + "=" * (-len(sys.argv[2]) % 4))
sys.exit(0 if any(len(k) == 64 and verify(bytes.fromhex(k), sig, msg) for k in sys.argv[3:]) else 1)
PY
)"
release_python_ok() {
    python3 -I -c 'import base64, hashlib, sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1
}
# release_verifier — the tool this node verifies a release signature with:
# openssl, python, or nothing.
release_verifier() {
    if release_openssl_ok; then echo openssl; elif release_python_ok; then echo python; fi
}

# release_sig_ok DATA SIGFILE SCRATCH — 0 when a pinned release key verifies
# the `noo-sig1.<base64url ed25519 signature>` in SIGFILE over DATA's bytes,
# with $RELEASE_VERIFIER (release_verifier).
release_sig_ok() {
    _rs_sig="$(tr -d ' \r\n' < "$2")"
    case "$_rs_sig" in noo-sig1.*) _rs_sig="${_rs_sig#noo-sig1.}" ;; *) return 1 ;; esac
    printf '%s\n' "$_rs_sig" | LC_ALL=C grep -qxE '[A-Za-z0-9_-]{86}' || return 1
    if [ "${RELEASE_VERIFIER:-}" = python ]; then
        # shellcheck disable=SC2086
        python3 -I -c "$RELEASE_PY_ED25519" "$1" "$_rs_sig" $RELEASE_PUBKEYS_HEX >/dev/null 2>&1
        return
    fi
    [ "${RELEASE_VERIFIER:-}" = openssl ] || return 1
    printf '%s==\n' "$_rs_sig" | tr '_-' '/+' | openssl base64 -d -A > "$3/release.sig" 2>/dev/null || return 1
    [ "$(wc -c < "$3/release.sig")" -eq 64 ] || return 1
    for _rs_k in $RELEASE_PUBKEYS_HEX; do
        printf '%s\n' "$_rs_k" | LC_ALL=C grep -qxE '[0-9a-f]{64}' || continue
        # SubjectPublicKeyInfo for Ed25519: the fixed 12-byte prefix + the key.
        # shellcheck disable=SC2059
        printf "$(printf '302a300506032b6570032100%s' "$_rs_k" | sed 's/../\\x&/g')" > "$3/release.der"
        if openssl pkeyutl -verify -pubin -keyform DER -inkey "$3/release.der" -rawin \
            -in "$1" -sigfile "$3/release.sig" >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}

# release_ver_key V — a fixed-width sort key for X.Y.Z or X.Y.Z-rc.N (a final
# sorts after its rcs; `stack-` and `v` prefixes are dropped). Fails for any
# other shape, so only plain digits ever reach the arithmetic.
release_ver_key() {
    _rv="${1#stack-}"; _rv="${_rv#v}"
    printf '%s\n' "$_rv" | LC_ALL=C grep -qxE '[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(-rc\.[0-9]{1,4})?' || return 1
    _rv_rc=99999
    case "$_rv" in *-rc.*) _rv_rc="${_rv##*-rc.}"; _rv="${_rv%-rc.*}" ;; esac
    _rv_a="${_rv%%.*}"; _rv_b="${_rv#*.}"; _rv_c="${_rv_b#*.}"; _rv_b="${_rv_b%%.*}"
    printf '%05d%05d%05d%05d\n' "$((10#$_rv_a))" "$((10#$_rv_b))" "$((10#$_rv_c))" "$((10#$_rv_rc))"
}
# release_older A B — 0 when A is an OLDER release than B (both well-formed).
release_older() {
    _ro_a="$(release_ver_key "$1")" || return 1
    _ro_b="$(release_ver_key "$2")" || return 1
    [ "$_ro_a" \< "$_ro_b" ]
}
# release_floor_of KEY — the recorded floor for `release` or `stack`, or nothing.
release_floor_of() {
    [ -f "$RELEASE_FLOOR" ] || return 0
    sed -n "s/^$1 //p" "$RELEASE_FLOOR" | head -1
}
# release_names_for SUMS SHA — every asset name SUMS lists with that sha256.
release_names_for() {
    awk -v s="$2" 'NF >= 2 && tolower($1) == s { n = $2; sub(/^\*/, "", n); sub(/.*\//, "", n); print n }' "$1"
}
# release_refuse_ahead KEY V F P NEED — the staged release is older than this
# node's record allows: the node is AHEAD of its controller (i940). One line,
# the same words as noo-cli release_gate::ahead_line, exit 75.
release_refuse_ahead() {
    echo "noo-apply: REFUSED $1 $2 — this node is ahead of its controller (it applied $3${4:+ after $4}; the controller staged $2): roll the controller to $5 or later (noo upgrade --stack), then this node takes its bundles again (75)" >&2
    logger -t noo-apply "REFUSED release check: $1 $2 — node ahead of its controller ($3${4:+ after $4})" 2>/dev/null || true
    NOO_REFUSAL=node_ahead_of_controller; exit 75
}
# release_floor_check WHAT VALUE KEY — the one-step-back rule for KEY
# (`release` or `stack`). The record keeps the last two FINALS applied:
# KEY-final (newest) and KEY-prev (the one before). A final is accepted when it
# is not older than KEY-prev (KEY-final while only one is recorded); an rc when
# its release (the X.Y.Z of X.Y.Z-rc.N) is not older than KEY-final: an rc of
# the current or a later release. Nothing recorded: any signed list.
release_floor_check() {
    _rf_f="$(release_floor_of "$3-final")"; _rf_p="$(release_floor_of "$3-prev")"
    for _rf_x in "$_rf_f" "$_rf_p"; do
        if [ -n "$_rf_x" ] && ! release_ver_key "$_rf_x" >/dev/null; then
            NOO_REFUSAL=release_list_invalid; release_refuse "$1" "the floor record $RELEASE_FLOOR names '$_rf_x', which is not a version"
        fi
    done
    [ -n "$_rf_f" ] || return 0
    case "$2" in
        *-rc.*)
            if release_older "${2%-rc.*}" "$_rf_f"; then
                release_refuse_ahead "$3" "$2" "$_rf_f" "$_rf_p" "$_rf_f"
            fi ;;
        *)
            if release_older "$2" "${_rf_p:-$_rf_f}"; then
                release_refuse_ahead "$3" "$2" "$_rf_f" "$_rf_p" "${_rf_p:-$_rf_f}"
            fi ;;
    esac
    return 0
}
# release_floor_next KEY VALUE — "<final> <prev>" for KEY after applying VALUE:
# a newer final shifts the record by one; an rc, or a final already recorded
# or between the two, leaves it as it is (the oldest accepted never goes down).
release_floor_next() {
    _rn_f="$(release_floor_of "$1-final")"; _rn_p="$(release_floor_of "$1-prev")"
    case "$2" in
        ''|*-rc.*) : ;;
        *)
            if [ -z "$_rn_f" ]; then
                _rn_f="$2"
            elif release_older "$_rn_f" "$2"; then
                _rn_p="$_rn_f"; _rn_f="$2"
            fi ;;
    esac
    echo "$_rn_f $_rn_p"
}

# Every release also vouches for its PREVIOUS FINAL (the release job derives
# them by digest): sha256sums.txt rows `<sha>  <asset>@v<prev>`, lock rows
# `# node-agent-sha256@v<prev> linux/<arch> <sha>`. A payload matched only by
# such a row is judged by the floor as release <prev> (one final back is
# accepted, two back refused), and the record then does not move. A list may
# name ONE such tag, a final older than the list's own release.
# release_prev_tag FILE KIND OWN — the one tag FILE's `@v` rows name, or
# nothing; refuses (75) a second tag, an rc, or one not older than OWN.
release_prev_tag() {
    case "$2" in
        sums) _rp="$(awk 'NF >= 2 { n = $2; sub(/^\*/, "", n); sub(/.*\//, "", n); if (n ~ /@v/) { sub(/.*@v/, "", n); print n } }' "$1" | sort -u)" ;;
        lock) _rp="$(sed -n 's/^# node-agent-sha256@v\([^ ]*\) .*$/\1/p' "$1" | sort -u)" ;;
    esac
    [ -n "$_rp" ] || return 0
    _rp_what="release-sums"; [ "$2" = lock ] && _rp_what="release-lock"
    if [ "$(printf '%s\n' "$_rp" | grep -c .)" != 1 ]; then
        NOO_REFUSAL=release_list_invalid; release_refuse "$_rp_what" "it vouches for more than one previous release ($(printf '%s' "$_rp" | tr '\n' ' '))"
    fi
    case "$_rp" in *-rc.*) NOO_REFUSAL=release_list_invalid; release_refuse "$_rp_what" "its previous-release rows name an rc ($_rp), not a final" ;; esac
    if ! release_ver_key "$_rp" >/dev/null || ! release_older "$_rp" "$3"; then
        NOO_REFUSAL=release_list_invalid; release_refuse "$_rp_what" "its previous-release rows name $_rp, which is not a final older than $3"
    fi
    printf '%s\n' "$_rp"
}
# Generation 1 has no release check: no row, current or previous, installs one.
RELEASE_MIN_APPLIER_GENERATION=2

# release_check WORK SCRATCH — refuses (75) unless every root-run payload the
# signed manifest names is in a release-signed list that is not older than the
# floor. Sets RELEASE_OK_VERSION / RELEASE_OK_STACK for release_floor_write.
release_check() {
    _rc_w="$1"; _rc_t="$2"
    RELEASE_OK_VERSION=""; RELEASE_OK_STACK=""
    # The kinds the SIGNED manifest names, never what is on disk.
    _rc_mk=" $(awk '!/^#/ && NF >= 2 {print $2}' "$_rc_w/manifest" | tr '\n' ' ') "
    _rc_root=""
    for _rc_k in $RELEASE_LISTED_KINDS agent-binary; do
        case "$_rc_mk" in *" $_rc_k "*) _rc_root="$_rc_root $_rc_k" ;; esac
    done
    [ -n "$_rc_root" ] || return 0
    _rc_root="${_rc_root# }"
    # The first roll's applier-only bootstrap (0.6.27, rc.2 install-matrix
    # UPGRADE cell): an older applier installs THIS applier from an
    # applier-only bundle (§1b) and re-execs it on the same bundle. Since
    # 0.6.28 that bundle carries the release-signed list (an older applier
    # self-replaces before its kind allowlist) and is checked below like any
    # other. One from an older controller carries none; when its one payload
    # IS the running applier there is nothing to install, so no refusal.
    # Exactly that case: the signed manifest names ONLY `applier`,
    # byte-identical to $SELF. A different applier, or any other kind beside
    # it, is checked below.
    if [ "$(printf '%s' "$_rc_mk" | tr -s ' ')" = " applier " ]; then
        _rc_have="$(sha256sum "$_rc_w/files/applier" 2>/dev/null | awk '{print $1}')"
        _rc_self="$(sha256sum "$SELF" 2>/dev/null | awk '{print $1}')"
        if [ -n "$_rc_have" ] && [ "$_rc_have" = "$_rc_self" ]; then
            echo "noo-apply: applier-only bundle: this applier is already installed (sha256 $_rc_have), nothing to install"
            return 0
        fi
    fi
    for _rc_k in release-sums release-sums.sig release-version; do
        case "$_rc_mk" in *" $_rc_k "*) : ;; *) NOO_REFUSAL=release_unlisted; release_refuse "$_rc_root" "the bundle carries root code but no release-signed list ($_rc_k)" ;; esac
        [ -f "$_rc_w/files/$_rc_k" ] || { NOO_REFUSAL=release_unlisted; release_refuse "$_rc_root" "the bundle names $_rc_k but lacks it"; }
    done
    RELEASE_VERIFIER="$(release_verifier)"
    if [ -z "$RELEASE_VERIFIER" ]; then
        NOO_REFUSAL=release_verifier_missing; release_refuse "$_rc_root" "this node cannot verify an Ed25519 release signature: it needs OpenSSL 3 or python3 (openssl here: $(openssl version 2>/dev/null | awk '{print $1, $2}'))"
    fi
    _rc_sums="$_rc_w/files/release-sums"
    if ! release_sig_ok "$_rc_sums" "$_rc_w/files/release-sums.sig" "$_rc_t"; then
        NOO_REFUSAL=release_list_invalid; release_refuse "release-sums" "its signature does not verify against a release key this applier pins"
    fi
    # The list names its release: release-version is the text whose sha256 is
    # the signed noo-release-version row.
    _rc_ver="$(tr -d '\r' < "$_rc_w/files/release-version")"
    if [ "$(wc -l < "$_rc_w/files/release-version")" != 1 ] || ! release_ver_key "$_rc_ver" >/dev/null; then
        NOO_REFUSAL=release_list_invalid; release_refuse "release-version" "it is not one X.Y.Z or X.Y.Z-rc.N line"
    fi
    _rc_vs="$(sha256sum "$_rc_w/files/release-version" | awk '{print $1}')"
    if ! release_names_for "$_rc_sums" "$_rc_vs" | grep -qx 'noo-release-version'; then
        NOO_REFUSAL=release_list_invalid; release_refuse "release-version" "$_rc_ver is not the release the signed list names"
    fi
    release_floor_check "release $_rc_ver" "$_rc_ver" release
    _rc_prev="$(release_prev_tag "$_rc_sums" sums "$_rc_ver")" || { NOO_REFUSAL=release_list_invalid; exit 75; }
    _rc_rec="$_rc_ver"
    for _rc_k in $RELEASE_LISTED_KINDS; do
        case "$_rc_mk" in *" $_rc_k "*) : ;; *) continue ;; esac
        [ -f "$_rc_w/files/$_rc_k" ] || { NOO_REFUSAL=release_unlisted; release_refuse "$_rc_k" "the bundle names it but lacks it"; }
        _rc_s="$(sha256sum "$_rc_w/files/$_rc_k" | awk '{print $1}')"
        _rc_n="$(release_names_for "$_rc_sums" "$_rc_s")"
        if printf '%s\n' "$_rc_n" | LC_ALL=C grep -qE "$(release_asset_re "$_rc_k")"; then
            :
        elif [ -n "$_rc_prev" ] && printf '%s\n' "$_rc_n" | sed -n "s/@v$(printf '%s' "$_rc_prev" | sed 's/\./\\./g')\$//p" \
                | LC_ALL=C grep -qE "$(release_asset_re "$_rc_k")"; then
            # The previous final's own payload: judged as that release.
            release_floor_check "release $_rc_prev" "$_rc_prev" release
            _rc_rec="$_rc_prev"
        else
            NOO_REFUSAL=release_unlisted; release_refuse "$_rc_k" "sha256 $_rc_s is not in release $_rc_ver's signed list"
        fi
        if [ "$_rc_k" = applier ]; then
            _rc_g="$(grep -m1 -E '^NOO_APPLY_GENERATION=[0-9]+$' "$_rc_w/files/applier" | cut -d= -f2)"
            if [ "${_rc_g:-0}" -lt "$RELEASE_MIN_APPLIER_GENERATION" ]; then
                NOO_REFUSAL=release_unlisted; release_refuse applier "sha256 $_rc_s is applier generation ${_rc_g:-0}, which has no release check; a node keeps generation $RELEASE_MIN_APPLIER_GENERATION or later, a step back included"
            fi
        fi
    done
    case "$_rc_mk" in *" agent-binary "*)
        for _rc_k in release-lock release-lock.sig; do
            case "$_rc_mk" in *" $_rc_k "*) : ;; *) NOO_REFUSAL=release_unlisted; release_refuse agent-binary "the bundle carries the agent but not the release-signed stack lock ($_rc_k)" ;; esac
            [ -f "$_rc_w/files/$_rc_k" ] || { NOO_REFUSAL=release_unlisted; release_refuse agent-binary "the bundle names $_rc_k but lacks it"; }
        done
        _rc_lock="$_rc_w/files/release-lock"
        if ! release_sig_ok "$_rc_lock" "$_rc_w/files/release-lock.sig" "$_rc_t"; then
            NOO_REFUSAL=release_list_invalid; release_refuse "release-lock" "its signature does not verify against a release key this applier pins"
        fi
        _rc_tag="$(sed -n 's/^# stack //p' "$_rc_lock" | tr -d '\r' | sort -u)"
        if [ "$(printf '%s\n' "$_rc_tag" | grep -c .)" != 1 ] || ! release_ver_key "$_rc_tag" >/dev/null; then
            NOO_REFUSAL=release_list_invalid; release_refuse "release-lock" "it does not name exactly one stack tag"
        fi
        release_floor_check "stack $_rc_tag" "$_rc_tag" stack
        _rc_lprev="$(release_prev_tag "$_rc_lock" lock "$_rc_tag")" || { NOO_REFUSAL=release_list_invalid; exit 75; }
        RELEASE_OK_STACK="$_rc_tag"
        _rc_s="$(sha256sum "$_rc_w/files/agent-binary" | awk '{print $1}')"
        if LC_ALL=C grep -qxE "# node-agent-sha256 linux/(amd64|arm64) $_rc_s" "$_rc_lock"; then
            :
        elif [ -n "$_rc_lprev" ] && LC_ALL=C grep -qxE "# node-agent-sha256@v$(printf '%s' "$_rc_lprev" | sed 's/\./\\./g') linux/(amd64|arm64) $_rc_s" "$_rc_lock"; then
            release_floor_check "stack v$_rc_lprev" "v$_rc_lprev" stack
            RELEASE_OK_STACK="v$_rc_lprev"
        else
            NOO_REFUSAL=release_unlisted; release_refuse agent-binary "sha256 $_rc_s is not in stack $_rc_tag's signed lock"
        fi
        ;;
    esac
    RELEASE_OK_VERSION="$_rc_rec"
    return 0
}

# release_floor_write VERSION STACK — record what this apply verified
# (release_floor_next). Root-owned, 0644, replaced atomically.
release_floor_write() {
    read -r _rw_rf _rw_rp <<EOF_FLOOR
$(release_floor_next release "$1")
EOF_FLOOR
    read -r _rw_sf _rw_sp <<EOF_FLOOR
$(release_floor_next stack "$2")
EOF_FLOOR
    [ -n "$_rw_rf$_rw_sf" ] || return 0
    {
        echo "# noo-apply (i908): the last two finals this node applied; it steps back at most one. Written by the applier."
        [ -z "$_rw_rf" ] || echo "release-final $_rw_rf"
        [ -z "$_rw_rp" ] || echo "release-prev $_rw_rp"
        [ -z "$_rw_sf" ] || echo "stack-final $_rw_sf"
        [ -z "$_rw_sp" ] || echo "stack-prev $_rw_sp"
    } > "$RELEASE_FLOOR.next"
    chmod 644 "$RELEASE_FLOOR.next"
    mv -f "$RELEASE_FLOOR.next" "$RELEASE_FLOOR"
}
# END release_check
release_check "$WORK" "$KEYS"

# ── 1b. Applier self-update comes FIRST (2026-09-03): a bundle that carries
# a newer noo-apply must be applied BY that noo-apply, or every new kind in
# the same bundle is refused by the old one (HOST3 refused `cli-binary`
# with 76 while the controller printed success). The payload's sha is
# checked against the signed manifest here, before anything else runs;
# then the new applier is exec'd on the same bundle. NOO_APPLY_REEXEC
# guards against loops; an identical applier is skipped.
if [ -f "$WORK/files/applier" ] && [ -z "${NOO_APPLY_REEXEC:-}" ]; then
    want="$(awk '$2 == "applier" {print $1}' "$WORK/manifest")"
    have="$(sha256sum "$WORK/files/applier" | awk '{print $1}')"
    [ -n "$want" ] && [ "$want" = "$have" ] || { echo "noo-apply: applier payload does not match the signed manifest" >&2; NOO_REFUSAL=payload_checksum; exit 74; }
    cur="$(sha256sum "$SELF" 2>/dev/null | awk '{print $1}')"
    if [ "$cur" != "$have" ]; then
        head -1 "$WORK/files/applier" | grep -q '^#!' || { echo "noo-apply: applier payload has no shebang" >&2; NOO_REFUSAL=script_payload_invalid; exit 65; }
        grep -q 'noo-apply' "$WORK/files/applier" || { echo "noo-apply: applier payload does not look like noo-apply" >&2; NOO_REFUSAL=script_payload_invalid; exit 65; }
        # The downgrade floor: never replace this applier with
        # one of a lower generation. An applier with no generation line
        # predates the retirement of the CA-signed lane.
        _pgen="$(grep -m1 -E '^NOO_APPLY_GENERATION=[0-9]+$' "$WORK/files/applier" | cut -d= -f2)"
        if [ "${_pgen:-0}" -lt "$NOO_APPLY_GENERATION" ]; then
            echo "noo-apply: REFUSED — the bundle's applier is generation ${_pgen:-0}, older than this one ($NOO_APPLY_GENERATION); installing it would re-open retired lanes" >&2
            logger -t noo-apply "REFUSED bundle: applier downgrade (generation ${_pgen:-0} < $NOO_APPLY_GENERATION)" 2>/dev/null || true
            NOO_REFUSAL=applier_downgrade; exit 65
        fi
    fi
    if [ "$cur" != "$have" ] && [ "$VERIFY_ONLY" != 1 ]; then
        install -m 755 -o root -g root "$WORK/files/applier" /usr/local/bin/noo-apply.next
        mv /usr/local/bin/noo-apply.next /usr/local/bin/noo-apply
        echo "noo-apply: applier updated from the bundle — re-running under the new applier"
        rm -rf "$WORK"; trap - EXIT
        NOO_APPLY_REEXEC=1 exec /usr/local/bin/noo-apply "$BUNDLE"
    fi
fi

# ── 2. Integrity + allowlist: every file must match, every kind be known ───
while read -r sum kind; do
    [ -n "$sum" ] || continue
    # Header lines were consumed above; they name no payload.
    case "$sum" in \#*) continue ;; esac
    case " $KNOWN_KINDS " in
        *" $kind "*) : ;;
        *) addon_leaf_kind_ok "$kind" || { echo "noo-apply: unknown kind '$kind' — this node's applier is older than the bundle (or the kind is malformed); refusing" >&2; NOO_REFUSAL=applier_too_old; exit 76; } ;;
    esac
    f="$WORK/files/$kind"
    [ -f "$f" ] || { echo "noo-apply: manifest names '$kind' but the bundle lacks it" >&2; NOO_REFUSAL=manifest_file_mismatch; exit 65; }
    actual="$(sha256sum "$f" | awk '{print $1}')"
    [ "$actual" = "$sum" ] || { echo "noo-apply: sha256 mismatch for '$kind'" >&2; NOO_REFUSAL=payload_checksum; exit 74; }
done < "$WORK/manifest"
# …and every file must be NAMED by the signed manifest. Install blocks below
# key on a file's presence, so an unlisted file would be installed unsigned.
for _f in "$WORK"/files/*; do
    [ -e "$_f" ] || continue
    _k="$(basename "$_f")"
    awk -v k="$_k" '!/^#/ && $2 == k {found=1} END {exit !found}' "$WORK/manifest" || {
        echo "noo-apply: REFUSED — the bundle carries files/$_k, which the signed manifest does not name" >&2
        logger -t noo-apply "REFUSED bundle: unmanifested file $_k" 2>/dev/null || true
        NOO_REFUSAL=manifest_file_mismatch; exit 65
    }
done

# ── 2b. Env files and units carry only their fixed shape ( A4/A5)
#
# agent-env and harness-env are EnvironmentFiles read by pid 1, so a line in
# them can change what executes (LD_PRELOAD, PATH). They used to be checked
# only for NODE_ID; now every line must be a comment, blank, or a KEY this
# kind is rendered with (the keys of node-agent-go/deploy/*.env.tmpl — a
# guard test pins the lists to the templates), PATH and DOCKER_HOST must be
# exactly the rendered values, and no value may carry a command substitution.
# agent-unit and harness-unit must be the shipped unit's SHAPE: only the
# directives it uses, and ExecStart / User / groups / env file pinned, so a
# text file can no longer name a root command. Checked for every kind in the
# bundle BEFORE anything is installed, so a refused bundle changes nothing.
# A refusal exits 65 with the line that failed, and logs it.
# BEGIN env_unit_shape
AGENT_ENV_KEYS="NODE_ID NODE_IP NODE_TIER GPU_MODEL CONTROLLER_URL NATS_URL NOO_NODE_AGENT_TOKEN NOO_CLUSTER_SECRET NOO_PKI_DIR NOO_TLS_CA NOO_TLS_CERT NOO_TLS_KEY NOO_MTLS_NODES NODE_AGENT_BIND OLLAMA_URL NOO_SELF_NODE NOO_DATA_ROOT HF_CACHE_DIR MODELS_DIR OLLAMA_DATA_DIR NOO_MODEL_CACHE_URL PATH NOO_FORCE_GPU NOO_OLLAMA_GPU_COUNT NOO_IMAGE_PREFIX NOO_IMAGE_TAG NODE_AGENT_PORT LOG_LEVEL DOCKER_HOST"
# Inert keys an older controller still renders: accepted, never acted on.
# NOO_APPLY_ACCEPT_CA_SIGNED gated the CA-signed lane; NOO_CLUSTER_TOKEN_V1 was
# the v1 cluster-token gate (deleted: v1 is always refused).
AGENT_ENV_INERT_KEYS="NOO_APPLY_ACCEPT_CA_SIGNED NOO_CLUSTER_TOKEN_V1"
HARNESS_ENV_KEYS="NODE_ID NOO_GATEWAY_URL NATS_URL NATS_NODE_USER NATS_NODE_PASSWORD NOO_TLS_CA NOO_TLS_CERT NOO_TLS_KEY NOO_HARNESS_MODEL_URL NOO_NODE_AGENT_TOKEN NOO_CLUSTER_SECRET NOO_HARNESS_MODEL NOO_HARNESS_BACKEND NOO_HARNESS_MAX_TURNS RUST_LOG"
AGENT_ENV_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/wsl/lib"
AGENT_ENV_DOCKER_HOST="unix:///var/run/docker.sock"

_shape_refuse() {  # $1 kind, $2 reason
    echo "noo-apply: REFUSED $1 — $2 (env files and units carry only their fixed shape)" >&2
    logger -t noo-apply "REFUSED bundle: $1 $2" 2>/dev/null || true
    return 65
}

# env_payload_ok FILE KIND "ALLOWED KEYS"
env_payload_ok() {
    _f="$1"; _kind="$2"; _keys=" $3 "; _n=0
    while IFS= read -r _line || [ -n "$_line" ]; do
        _n=$((_n + 1))
        _line="$(printf '%s' "$_line" | tr -d '\r')"
        case "$_line" in ''|'#'*) continue ;; esac
        _k="${_line%%=*}"
        [ "$_k" != "$_line" ] || { _shape_refuse "$_kind" "line $_n is not KEY=value"; NOO_REFUSAL=env_shape; return 65; }
        _v="${_line#*=}"
        case "$_keys" in
            *" $_k "*) : ;;
            *) _shape_refuse "$_kind" "line $_n sets '$_k', which is not a key $_kind is rendered with"; NOO_REFUSAL=env_shape; return 65 ;;
        esac
        case "$_v" in
            *'`'*|*'$('*) _shape_refuse "$_kind" "line $_n ($_k) carries a command substitution"; NOO_REFUSAL=env_shape; return 65 ;;
        esac
        case "$_k" in
            PATH) [ "$_v" = "$AGENT_ENV_PATH" ] || { _shape_refuse "$_kind" "PATH is not the rendered value"; NOO_REFUSAL=env_shape; return 65; } ;;
            DOCKER_HOST) [ "$_v" = "$AGENT_ENV_DOCKER_HOST" ] || { _shape_refuse "$_kind" "DOCKER_HOST is not the local socket"; NOO_REFUSAL=env_shape; return 65; } ;;
            NOO_APPLY_ACCEPT_CA_SIGNED) [ "$_v" = 0 ] || { _shape_refuse "$_kind" "NOO_APPLY_ACCEPT_CA_SIGNED may only say 0"; NOO_REFUSAL=env_shape; return 65; } ;;
            NOO_CLUSTER_TOKEN_V1) case "$_v" in ''|0|1) : ;; *) _shape_refuse "$_kind" "NOO_CLUSTER_TOKEN_V1 may only say 0, 1 or nothing"; NOO_REFUSAL=env_shape; return 65 ;; esac ;;
            NODE_AGENT_BIND) case "$_v" in all) : ;; *[!0-9a-fA-F:.,]*) _shape_refuse "$_kind" "NODE_AGENT_BIND may only be all, an address, or a comma list of addresses"; NOO_REFUSAL=env_shape; return 65 ;; esac ;;
        esac
    done < "$_f"
    return 0
}

# unit_payload_ok FILE KIND — byte-for-byte one of the units this release
# ships (node-agent-go/deploy/noo-{node-agent,harness}.service; the guard
# test pins these sums to those files). A directive check let a `User=` in
# the wrong section, a `StandardOutput=file:` that pid 1 opens as root, or a
# line hidden behind a CR through; an exact match lets nothing through.
AGENT_UNIT_SHA256="fa1deaf48ff3b03dda26cbbcc650322278c21845eeb321804ce2f9feafdd3639"
HARNESS_UNIT_SHA256="6ce5d363e5ada9c70635a7c3b5f23002a80796f505ff2a9aac1fda9f531b0e0b"
unit_payload_ok() {
    _f="$1"; _kind="$2"
    case "$_kind" in
        agent-unit) _want="$AGENT_UNIT_SHA256" ;;
        harness-unit) _want="$HARNESS_UNIT_SHA256" ;;
        *) _shape_refuse "$_kind" "is not a unit kind"; NOO_REFUSAL=unit_shape; return 65 ;;
    esac
    _have="$(sha256sum "$_f" | awk '{print $1}')"
    case " $_want " in
        *" $_have "*) return 0 ;;
    esac
    _shape_refuse "$_kind" "is not the unit this release ships (sha256 $_have)"
    NOO_REFUSAL=unit_shape; return 65
}

# text_payload_ok FILE KIND — no CR and no NUL anywhere. systemd ends a line
# at a lone CR (and at NUL), while `read` and grep do not see one there, so
# a directive or key hidden behind either would reach pid 1 unchecked. Every
# text kind is held to this, including the merges (nats-creds,
# fleet-secrets), whose lines land in an EnvironmentFile.
TEXT_KINDS="agent-env harness-env nats-creds fleet-secrets host-telemetry teardown cli-user signing-pub ca.crt node.crt node.key agent-unit harness-unit restart-backends vendor-cli-manifest vendor-cli-2-manifest vendor-cli-3-manifest release-sums release-sums.sig release-version release-lock release-lock.sig netns-unit"
text_payload_ok() {
    if ! LC_ALL=C tr -d '\r\000' < "$1" | cmp -s - "$1"; then
        _shape_refuse "$2" "carries a carriage return or NUL byte"
        NOO_REFUSAL=payload_control_bytes; return 65
    fi
    return 0
}
# hostd_generation_of FILE — the highest `noo-hostd-generation=NN;` marker in
# a binary, 0 when it has none (or does not exist). Two digits, so the value
# is always a plain number before `[ -lt ]` sees it.
hostd_generation_of() {
    _g="$(LC_ALL=C grep -aoE 'noo-hostd-generation=[0-9]{2};' "$1" 2>/dev/null | tr -dc '0-9\n' | sort -n | tail -1)"
    _g="${_g#0}"
    printf '%s\n' "${_g:-0}"
}
# END env_unit_shape

# BEGIN binary_unchanged
# binary_unchanged PAYLOAD INSTALLED — true only when INSTALLED exists, is
# readable, and has the same sha256 as PAYLOAD. A missing file (first
# install), an unreadable one, or a sha that cannot be computed all return
# false, so the caller INSTALLS: the skip path needs positive proof of
# identity, never the absence of a difference. A restage that carries the
# bytes the node already runs then neither rewrites the file nor restarts the
# service for it, and the applied: summary says `<kind>=unchanged` (a
# different token from `<kind>`, which the controller reads as "installed").
binary_unchanged() {
    [ -f "$2" ] || return 1
    _bu_new="$(sha256sum "$1" 2>/dev/null | awk '{print $1}')"
    _bu_cur="$(sha256sum "$2" 2>/dev/null | awk '{print $1}')"
    [ -n "$_bu_new" ] && [ "$_bu_new" = "$_bu_cur" ]
}

# note_binary_sha KIND PAYLOAD — remember the sha256 of a binary this apply
# left running (installed or proven unchanged). Printed once at the very end
# as `binary-sha: kind=<sha256> …`: the node's own statement of what it runs,
# which is what lets the controller leave an identical binary out of the next
# bundle. Only kinds that reached a successful end are recorded; an applier
# that predates this prints none, and the controller then carries everything.
note_binary_sha() {
    _nb="$(sha256sum "$2" 2>/dev/null | awk '{print $1}')"
    [ -z "$_nb" ] || binary_shas="$binary_shas $1=$_nb"
}
# END binary_unchanged

# BEGIN config_unchanged
# config_unchanged PAYLOAD INSTALLED MODE OWNER:GROUP — the non-binary twin of
# binary_unchanged: true only when INSTALLED exists, is readable, has the same
# bytes as PAYLOAD, AND already carries the mode and owner:group the install
# would give it. A missing file (first install), an unreadable one, a stat
# that fails, or ANY difference in bytes, mode or owner returns false, so the
# caller INSTALLS exactly as before: the skip path needs positive proof of
# identity. A skipped kind sets no restart/reload flag and reports
# `<kind>=unchanged`, a token the controller's whole-token applier_applied
# lookup does not read as "installed".
config_unchanged() {
    [ -f "$2" ] || return 1
    cmp -s "$1" "$2" 2>/dev/null || return 1
    _cu_have="$(stat -c '%a %U:%G' "$2" 2>/dev/null)" || return 1
    [ "$_cu_have" = "$3 $4" ]
}
# END config_unchanged
# BEGIN vendor_install
# The vendor CLIs a node carries (i83 E1e). The controller fetched each,
# verified it against the sha256 pinned in
# config/harness-kinds.json (`noo cluster vendor stage`), and the bundle
# carries each in its own slot (VENDOR_SLOTS: `vendor-cli`, `vendor-cli-2`,
# …) with its own manifest (`<slot>-manifest`, JSON with one key per line,
# every value a plain string or null — read here with sed). Every slot is
# verified and installed on its own. This node never fetches them. Installed under
# $VENDOR_ROOT/<name>/<version>/, and the CLI gets a root-owned 0755 wrapper at
# $VENDOR_BIN/<name>, which is on the PATH of both the agent (its
# cliOnPath check) and the noo-harness unit (systemd's default PATH). The
# wrapper text is the same as noo-cli's cluster_vendor::wrapper_script
# (tests/test_vendor_apply_block.py holds them equal).
VENDOR_ROOT=/opt/noo/vendor
VENDOR_BIN=/usr/local/bin
VENDOR_OWN=1   # chown root:root; the block's test runs unprivileged with 0
VENDOR_MARK="# noomesh vendor wrapper:"
VENDOR_SHEBANG_HEX="23212f62696e2f7368"   # "#!/bin/sh": compared as hex so a binary file never reaches a shell substitution
# The slots, as noo-cli's cluster_vendor::VENDOR_SLOTS names them.
VENDOR_SLOTS="vendor-cli vendor-cli-2 vendor-cli-3"

# vendor_get MANIFEST KEY — "KEY": "value" on its own line → value; empty for
# null or absent.
vendor_get() {
    sed -n "s/^  \"$2\": \"\\([^\"\\\\]*\\)\",\\{0,1\\}\$/\\1/p" "$1" | head -1
}
_vendor_re() { [ -n "$1" ] && printf '%s\n' "$1" | LC_ALL=C grep -qxE "$2"; }
_vendor_path_ok() {
    _vendor_re "$1" '[A-Za-z0-9._/@+-]{1,200}' || return 1
    case "/$1/" in */../*|*/./*|*//*) return 1 ;; esac
    return 0
}
_vendor_refuse() {
    echo "noo-apply: REFUSED $1 — $2" >&2
    logger -t noo-apply "REFUSED $1: $2" 2>/dev/null || true
    return 65
}
# vendor_manifest_ok MANIFEST KIND — the manifest's every value is one this
# block may interpolate into a path or a script; KIND is the slot.
# 0, or 65 with the reason.
vendor_manifest_ok() {
    _vm_n="$(vendor_get "$1" name)"; _vm_v="$(vendor_get "$1" version)"
    _vm_s="$(vendor_get "$1" sha256)"; _vm_u="$(vendor_get "$1" unpack)"
    _vendor_re "$_vm_n" '[a-z][a-z0-9-]{0,63}' || { _vendor_refuse "$2" "name '$_vm_n' is not a plain name"; NOO_REFUSAL=vendor_cli_invalid; return 65; }
    case "$_vm_n" in noo*) _vendor_refuse "$2" "name '$_vm_n' would shadow a noomesh binary"; NOO_REFUSAL=vendor_cli_invalid; return 65 ;; esac
    _vendor_re "$_vm_v" '[A-Za-z0-9][A-Za-z0-9._+-]{0,63}' || { _vendor_refuse "$2" "version '$_vm_v' is not a plain version"; NOO_REFUSAL=vendor_cli_invalid; return 65; }
    _vendor_re "$_vm_s" '[0-9a-f]{64}' || { _vendor_refuse "$2" "sha256 is not 64 lowercase hex"; NOO_REFUSAL=vendor_cli_invalid; return 65; }
    case "$_vm_u" in tgz|zip|none) : ;; *) _vendor_refuse "$2" "unpack '$_vm_u' is not tgz, zip or none"; NOO_REFUSAL=vendor_cli_invalid; return 65 ;; esac
    _vendor_path_ok "$(vendor_get "$1" entry)" || { _vendor_refuse "$2" "entry is not a plain relative path"; NOO_REFUSAL=vendor_cli_invalid; return 65; }
    return 0
}
# _vendor_members_ok LISTING — no member is absolute or climbs out with ..
_vendor_members_ok() {
    ! printf '%s\n' "$1" | LC_ALL=C grep -qE '^/|(^|/)\.\.(/|$)'
}
# vendor_unpack PAYLOAD UNPACK DEST ENTRY — DEST exists and is empty.
vendor_unpack() {
    case "$2" in
        tgz)
            _vu_l="$(LC_ALL=C tar -tzf "$1" 2>/dev/null)" || { echo "noo-apply: vendor: $2 artefact is not a readable archive" >&2; NOO_REFUSAL=vendor_cli_invalid; return 65; }
            _vendor_members_ok "$_vu_l" || { echo "noo-apply: vendor: the archive names a path outside its own directory" >&2; NOO_REFUSAL=vendor_cli_invalid; return 65; }
            LC_ALL=C tar -tvzf "$1" 2>/dev/null | LC_ALL=C grep -qE ' -> /' \
                && { echo "noo-apply: vendor: the archive carries an absolute symlink" >&2; NOO_REFUSAL=vendor_cli_invalid; return 65; }
            tar --no-same-owner -xzf "$1" -C "$3" ;;
        zip)
            command -v unzip >/dev/null 2>&1 || { echo "noo-apply: vendor: a zip artefact needs unzip on this node" >&2; NOO_REFUSAL=tool_missing; return 69; }
            _vu_l="$(unzip -Z1 "$1" 2>/dev/null)" || { echo "noo-apply: vendor: zip artefact is not readable" >&2; NOO_REFUSAL=vendor_cli_invalid; return 65; }
            _vendor_members_ok "$_vu_l" || { echo "noo-apply: vendor: the archive names a path outside its own directory" >&2; NOO_REFUSAL=vendor_cli_invalid; return 65; }
            unzip -q -o "$1" -d "$3" ;;
        none)
            install -m 755 "$1" "$3/$4" ;;
    esac
}
# vendor_install PAYLOAD MANIFEST KIND — verify PAYLOAD against the manifest's
# sha256 again (the bundle's own manifest already did; defence in depth),
# unpack it to $VENDOR_ROOT/<name>/<version>/ through a staging directory
# and an atomic rename. Sets _vi_outcome to installed or unchanged (that
# version, from those exact bytes, is already there).
vendor_install() {
    _vi_n="$(vendor_get "$2" name)"; _vi_v="$(vendor_get "$2" version)"
    _vi_s="$(vendor_get "$2" sha256)"; _vi_u="$(vendor_get "$2" unpack)"
    _vi_got="$(sha256sum "$1" | awk '{print $1}')"
    [ "$_vi_got" = "$_vi_s" ] || { _vendor_refuse "$3" "payload sha256 $_vi_got is not the manifest's $_vi_s"; NOO_REFUSAL=vendor_cli_invalid; return 65; }
    _vi_dest="$VENDOR_ROOT/$_vi_n/$_vi_v"
    if [ -f "$_vi_dest/.noo-sha256" ] && [ "$(tr -d '\000' < "$_vi_dest/.noo-sha256")" = "$_vi_s" ]; then
        _vi_outcome=unchanged; return 0
    fi
    mkdir -p "$VENDOR_ROOT/$_vi_n" && chmod 755 "$VENDOR_ROOT" "$VENDOR_ROOT/$_vi_n"
    _vi_stage="$VENDOR_ROOT/$_vi_n/.$_vi_v.next"
    rm -rf "$_vi_stage"; mkdir -m 755 "$_vi_stage"
    _vi_e="$(vendor_get "$2" entry)"
    vendor_unpack "$1" "$_vi_u" "$_vi_stage" "$_vi_e" || { _vi_rc=$?; rm -rf "$_vi_stage"; return $_vi_rc; }
    [ -f "$_vi_stage/$_vi_e" ] || { rm -rf "$_vi_stage"; _vendor_refuse "$3" "entry $_vi_e is not in the artefact"; NOO_REFUSAL=vendor_cli_invalid; return 65; }
    # A native executable: ELF-checked like the agent and harness binaries.
    # (The vendors' Linux builds of Claude Code and Copilot CLI are
    # glibc-dynamic, unlike the static noomesh node binaries; a node below
    # their glibc floor fails at exec, which the harness reports as the
    # CLI's own error.)
    case "$(head -c 4 "$_vi_stage/$_vi_e" | od -An -tx1 | tr -d ' \n')" in
        7f454c46) : ;;
        *) rm -rf "$_vi_stage"; _vendor_refuse "$3" "entry $_vi_e is not an ELF executable"; NOO_REFUSAL=vendor_cli_invalid; return 65 ;;
    esac
    chmod 755 "$_vi_stage/$_vi_e"
    [ "$VENDOR_OWN" = 1 ] && chown -R root:root "$_vi_stage"
    chmod -R go-w "$_vi_stage"
    printf '%s\n' "$_vi_s" > "$_vi_stage/.noo-sha256"
    rm -rf "$_vi_dest"
    mv "$_vi_stage" "$_vi_dest"
    _vi_outcome=installed
}
# vendor_wrapper NAME VERSION ENTRY — the wrapper's text on stdout.
vendor_wrapper() {
    echo '#!/bin/sh'
    echo "$VENDOR_MARK $1 $2, staged by the controller; do not edit"
    echo "exec \"$VENDOR_ROOT/$1/$2/$3\" \"\$@\""
}
# vendor_write_wrapper NAME TEXTFILE — atomic replace at $VENDOR_BIN/NAME;
# _vw_outcome = written or unchanged.
vendor_write_wrapper() {
    if [ -f "$VENDOR_BIN/$1" ] && cmp -s "$2" "$VENDOR_BIN/$1"; then _vw_outcome=unchanged; return 0; fi
    if [ -e "$VENDOR_BIN/$1" ] && ! head -2 "$VENDOR_BIN/$1" 2>/dev/null | grep -qF "$VENDOR_MARK"; then
        echo "noo-apply: vendor: replacing $VENDOR_BIN/$1, which this applier did not write (a manual install)" >&2
    fi
    if [ "$VENDOR_OWN" = 1 ]; then
        install -m 755 -o root -g root "$2" "$VENDOR_BIN/.$1.next"
    else
        install -m 755 "$2" "$VENDOR_BIN/.$1.next"
    fi
    mv -f "$VENDOR_BIN/.$1.next" "$VENDOR_BIN/$1"
    _vw_outcome=written
}
# vendor_prune NAME KEEP — remove NAME's other versions, except one a
# wrapper this applier wrote still names.
vendor_prune() {
    for _vp_d in "$VENDOR_ROOT/$1"/*; do
        [ -d "$_vp_d" ] || continue
        _vp_v="$(basename "$_vp_d")"
        [ "$_vp_v" = "$2" ] && continue
        _vp_used=0
        for _vp_w in "$VENDOR_BIN"/*; do
            [ -f "$_vp_w" ] && [ "$(head -c 9 "$_vp_w" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "$VENDOR_SHEBANG_HEX" ] || continue
            head -2 "$_vp_w" | grep -qF "$VENDOR_MARK" || continue
            grep -qF "$VENDOR_ROOT/$1/$_vp_v/" "$_vp_w" && { _vp_used=1; break; }
        done
        [ "$_vp_used" = 1 ] || rm -rf "$_vp_d"
    done
}
# vendor_apply_slot DIR SLOT — one slot: the CLI and its wrapper, then
# pruning. Appends to $applied and records the binary sha like the binary
# kinds above; prints one `<slot>: …` line for the report.
vendor_apply_slot() {
    _va_m="$1/$2-manifest"
    _va_n="$(vendor_get "$_va_m" name)"; _va_v="$(vendor_get "$_va_m" version)"; _va_e="$(vendor_get "$_va_m" entry)"
    vendor_install "$1/$2" "$_va_m" "$2" || return $?
    _va_cli="$_vi_outcome"
    _va_w="$(mktemp)"
    vendor_wrapper "$_va_n" "$_va_v" "$_va_e" > "$_va_w"
    vendor_write_wrapper "$_va_n" "$_va_w"; rm -f "$_va_w"
    vendor_prune "$_va_n" "$_va_v"
    if [ "$_va_cli" = unchanged ] && [ "$_vw_outcome" = unchanged ]; then
        applied="$applied $2=unchanged"
        echo "$2: $_va_n $_va_v unchanged — already installed, nothing to do"
    else
        applied="$applied $2"
        echo "$2: $_va_n $_va_v installed ($VENDOR_ROOT/$_va_n/$_va_v, wrapper $VENDOR_BIN/$_va_n)"
    fi
    note_binary_sha "$2" "$1/$2"
    # By the CLI's own name too: the slot a CLI rides in can differ from one
    # bundle to the next, the name cannot (vendor_report_installed).
    binary_shas="$binary_shas vendor/$_va_n=$(vendor_get "$_va_m" sha256)"
    return 0
}
# vendor_report_installed — state the sha of every vendor CLI that is
# installed here, as `vendor/<name>=<sha256>`, whether or not THIS bundle
# carried it (a CLI the bundle left out is still installed; omitting it never
# removes it: only vendor_apply_slot installs or prunes, and only for a slot
# the bundle carries). The controller leaves a CLI out of a bundle only when
# the node's last report names the same bytes. A claim for bytes the node
# does not hold gains it nothing: it only decides what ITS OWN next bundle
# carries. Only an intact copy states a sha: a wrapper this applier wrote
# (not a symlink) naming name/version, whose directory under $VENDOR_ROOT is
# a real directory holding a well-formed `.noo-sha256` and an executable
# regular entry file. Names and shas only: no path ever leaves the node.
vendor_report_installed() {
    for _vr_w in "$VENDOR_BIN"/*; do
        [ -f "$_vr_w" ] && [ ! -L "$_vr_w" ] || continue
        [ "$(head -c 9 "$_vr_w" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "$VENDOR_SHEBANG_HEX" ] || continue
        _vr_h="$(sed -n 2p "$_vr_w" | tr -d '\000')"
        case "$_vr_h" in "$VENDOR_MARK "*) ;; *) continue ;; esac
        _vr_r="${_vr_h#"$VENDOR_MARK "}"
        _vr_n="${_vr_r%% *}"; _vr_v="${_vr_r#* }"; _vr_v="${_vr_v%%,*}"
        _vendor_re "$_vr_n" '[a-z][a-z0-9-]{0,63}' || continue
        _vendor_re "$_vr_v" '[A-Za-z0-9][A-Za-z0-9._+-]{0,63}' || continue
        case " $binary_shas " in *" vendor/$_vr_n="*) continue ;; esac
        _vr_d="$VENDOR_ROOT/$_vr_n/$_vr_v"
        [ -d "$_vr_d" ] && [ ! -L "$_vr_d" ] || continue
        _vr_e="$(sed -n 3p "$_vr_w" | tr -d '\000')"
        _vr_p="exec \"$_vr_d/"
        case "$_vr_e" in "$_vr_p"*'" "$@"') ;; *) continue ;; esac
        _vr_e="${_vr_e#"$_vr_p"}"; _vr_e="${_vr_e%'" "$@"'}"
        _vendor_path_ok "$_vr_e" || continue
        [ -f "$_vr_d/$_vr_e" ] && [ ! -L "$_vr_d/$_vr_e" ] && [ -x "$_vr_d/$_vr_e" ] || continue
        [ -f "$_vr_d/.noo-sha256" ] && [ ! -L "$_vr_d/.noo-sha256" ] || continue
        _vr_s="$(head -c 200 "$_vr_d/.noo-sha256" | tr -d '\n\000')"
        _vendor_re "$_vr_s" '[0-9a-f]{64}' || continue
        binary_shas="$binary_shas vendor/$_vr_n=$_vr_s"
    done
    return 0
}
# vendor_apply DIR — every slot the bundle carries, in order.
vendor_apply() {
    for _vs in $VENDOR_SLOTS; do
        [ -f "$1/$_vs" ] || continue
        vendor_apply_slot "$1" "$_vs" || return $?
    done
    return 0
}
# vendor_check DIR — before anything installs: each vendor payload rides with
# its manifest, the manifest is well-formed, the payload hashes to it, and
# no two slots install the same CLI.
vendor_check() {
    _vc_names=" "
    for _vc_k in $VENDOR_SLOTS; do
        [ -f "$1/$_vc_k" ] || [ -f "$1/$_vc_k-manifest" ] || continue
        [ -f "$1/$_vc_k" ] && [ -f "$1/$_vc_k-manifest" ] \
            || { _vendor_refuse "$_vc_k" "the payload and its manifest must ride together"; NOO_REFUSAL=vendor_cli_invalid; return 65; }
        vendor_manifest_ok "$1/$_vc_k-manifest" "$_vc_k" || return 65
        _vc_s="$(vendor_get "$1/$_vc_k-manifest" sha256)"
        [ "$(sha256sum "$1/$_vc_k" | awk '{print $1}')" = "$_vc_s" ] \
            || { _vendor_refuse "$_vc_k" "the payload does not hash to its manifest's sha256"; NOO_REFUSAL=vendor_cli_invalid; return 65; }
        _vc_n="$(vendor_get "$1/$_vc_k-manifest" name)"
        case "$_vc_names" in
            *" $_vc_n "*) _vendor_refuse "$_vc_k" "a second slot carries $_vc_n"; NOO_REFUSAL=vendor_cli_invalid; return 65 ;;
        esac
        _vc_names="$_vc_names$_vc_n "
    done
    return 0
}
# END vendor_install

for _k in $TEXT_KINDS; do
    [ -f "$WORK/files/$_k" ] && { text_payload_ok "$WORK/files/$_k" "$_k" || exit 65; }
done
# The vendor CLI (vendor_install above), judged before anything installs.
vendor_check "$WORK/files" || exit 65
case "$(ls "$WORK"/files/svc-*.crt "$WORK"/files/svc-*.key 2>/dev/null | head -1)" in
    "") : ;;
    *) for _f in "$WORK"/files/svc-*; do text_payload_ok "$_f" "$(basename "$_f")" || exit 65; done ;;
esac
[ -f "$WORK/files/agent-env" ] && { env_payload_ok "$WORK/files/agent-env" agent-env "$AGENT_ENV_KEYS $AGENT_ENV_INERT_KEYS" || exit 65; }
[ -f "$WORK/files/harness-env" ] && { env_payload_ok "$WORK/files/harness-env" harness-env "$HARNESS_ENV_KEYS" || exit 65; }
[ -f "$WORK/files/agent-unit" ] && { unit_payload_ok "$WORK/files/agent-unit" agent-unit || exit 65; }
[ -f "$WORK/files/harness-unit" ] && { unit_payload_ok "$WORK/files/harness-unit" harness-unit || exit 65; }

# The systemd floor for the harness's credentials (finding 116, i637 follow-up).
# The unit loads the CA and the harness pair with LoadCredential=, which
# systemd added in 247. An older systemd ignores those lines with a warning,
# the env still names /run/credentials/noo-harness.service/, the harness finds
# nothing there and stops, and Restart=always brings it back every 30 s,
# forever. Installing that pair is a known loop, so on such a node:
#   * the harness-unit is REFUSED: the installed unit stays as it is;
#   * the harness-env still applies (its model, gateway, NATS lines stay
#     current), but its three NOO_TLS_* lines go back to the files the
#     pre-credentials harness read (harness_env_off_credentials);
#   * everything else in the bundle applies, the harness pair included.
# The refusal rides the `applied:` line as HARNESS_SYSTEMD_REFUSED_TAG<N>
# (cluster_verify.rs reads it from the apply report) and the journal.
# Only a version READ as a number is judged: no systemctl, or one that does
# not say, keeps the bundle as it is.
HARNESS_SYSTEMD_FLOOR=247
HARNESS_SYSTEMD_REFUSED_TAG="harness-unit=REFUSED-systemd"
HARNESS_REFUSED=""
# harness_env_off_credentials FILE — rewrite the NOO_TLS_* lines that name
# the harness's credentials directory to the /etc/noo/pki files the unit
# without LoadCredential= reads. Other lines are untouched.
harness_env_off_credentials() {
    sed -i \
        -e 's#^NOO_TLS_CA=/run/credentials/noo-harness\.service/ca\.crt$#NOO_TLS_CA=/etc/noo/pki/ca.crt#' \
        -e 's#^NOO_TLS_CERT=/run/credentials/noo-harness\.service/node\.crt$#NOO_TLS_CERT=/etc/noo/pki/harness/node.crt#' \
        -e 's#^NOO_TLS_KEY=/run/credentials/noo-harness\.service/node\.key$#NOO_TLS_KEY=/etc/noo/pki/harness/node.key#' \
        "$1"
}
if [ -f "$WORK/files/harness-unit" ] && grep -q '^LoadCredential=' "$WORK/files/harness-unit"; then
    _sdv="$(systemctl --version 2>/dev/null | awk 'NR == 1 && $1 == "systemd" {print $2}')"
    _sdv="${_sdv%%[!0-9]*}"
    if [ -n "$_sdv" ] && [ "$_sdv" -lt "$HARNESS_SYSTEMD_FLOOR" ]; then
        echo "noo-apply: REFUSED harness-unit — systemd $_sdv is older than $HARNESS_SYSTEMD_FLOOR and cannot load the harness's credentials (LoadCredential=); the installed harness unit stays, everything else applies" >&2
        logger -t noo-apply "REFUSED harness-unit: systemd $_sdv < $HARNESS_SYSTEMD_FLOOR (LoadCredential=)" 2>/dev/null || true
        rm -f "$WORK/files/harness-unit"
        [ -f "$WORK/files/harness-env" ] && harness_env_off_credentials "$WORK/files/harness-env"
        HARNESS_REFUSED=" $HARNESS_SYSTEMD_REFUSED_TAG$_sdv"
    fi
fi

# NODE_ID resolution order matters (found live 2026-08-18): the BUNDLE's
# agent-env is authoritative — it carries the operator-adopted name, which
# may differ from the hostname. On a FIRST install /etc/noo-node-agent.env
# does not exist yet (agent-env is applied later in THIS bundle), so reading
# it here fell back to the hostname and installed certs under the wrong path
# — the agent then crash-looped, cert-not-found. Read the staged agent-env
# first, then the installed env, then hostname.
# The signed header is now the first source: it says who the controller
# built this bundle for, it cannot be edited without breaking the
# signature, and §1a has already confirmed it does not contradict this
# node's installed identity. The old order (bundle agent-env, installed
# env, hostname) stays as the fallback for the same reason it was chosen
# live on 2026-08-18 -- the operator-adopted name may differ from the
# hostname, and on a first install nothing is on disk yet.
NODE_ID="$BUNDLE_NODE"
[ -n "$NODE_ID" ] || { [ -f "$WORK/files/agent-env" ] && NODE_ID="$(grep -E '^NODE_ID=' "$WORK/files/agent-env" | cut -d= -f2- || true)"; }
[ -n "$NODE_ID" ] || NODE_ID="$(grep -E '^NODE_ID=' /etc/noo-node-agent.env 2>/dev/null | cut -d= -f2- || true)"
NODE_ID="${NODE_ID:-$(hostname)}"

if [ "$VERIFY_ONLY" = 1 ]; then
    echo "verified-by: $SIG_VIA"
    echo "release-check: verified release=${RELEASE_OK_VERSION:-none} stack=${RELEASE_OK_STACK:-none} verifier=${RELEASE_VERIFIER:-none}"
    [ -n "$HARNESS_REFUSED" ] && echo "verify-only: refused:$HARNESS_REFUSED"
    echo "verify-only: every check passed; nothing installed"
    exit 0
fi

# BEGIN harness_egress
# Enforcement step 1: the noo-harness unit, and every vendor CLI it launches
# (they run in its cgroup and mount namespace), reach only loopback and the
# controller's own addresses (the hosts of NOO_GATEWAY_URL and NATS_URL) and
# cannot look up an internet name (docs/security/telemetry.md). Nothing else:
# the harness resolves no name at run time (its hosts file is rendered here),
# and its model endpoint is this node's agent on loopback. Containers it starts
# through Docker (the jail) live in Docker's cgroup, outside this hold; the
# jail's own network policy is their isolation.
# Rendered here, as root, on every apply:
#   /etc/noo/harness-net/{resolv.conf,hosts,nsswitch.conf}  what the unit sees
#   .../noo-harness.service.d/50-noomesh-egress.conf        the drop-in
# resolv.conf names 192.0.2.53 (TEST-NET-1, never in the allowlist): under
# IPAddressDeny a query dies at once with EPERM and sends no packet. Never a
# 127.x address: a host may run a resolver there, which would leak. The hosts
# file carries ONLY the names the harness needs (the hosts of
# NOO_GATEWAY_URL and NATS_URL), resolved HERE. A name that does not resolve
# is left out and tagged harness-egress=UNRESOLVED:<name>; there is no
# fallback to a real resolver, so a stale or missing entry fails to connect,
# loudly, rather than leaking. The probe says whether this systemd really
# enforces the deny; it never refuses the unit (the node agent gates the
# kinds that need it). Every path below is overridable so the block's tests
# run unprivileged.
HE_NET_DIR="${HE_NET_DIR:-/etc/noo/harness-net}"
HE_DROPIN_DIR="${HE_DROPIN_DIR:-/etc/systemd/system/noo-harness.service.d}"
HE_DROPIN="$HE_DROPIN_DIR/50-noomesh-egress.conf"
HE_UNIT="${HE_UNIT:-/etc/systemd/system/noo-harness.service}"
HE_ENV="${HE_ENV:-/etc/noo-harness.env}"
HE_NSSWITCH_SRC="${HE_NSSWITCH_SRC:-/etc/nsswitch.conf}"
HE_OWNER_ARGS="${HE_OWNER_ARGS--o root -g root}"   # empty in tests (not root)
HE_STAT_OWNER="${HE_STAT_OWNER-root:root}"
HE_RESOLVER_ADDR="192.0.2.53"
# Explicit prefixes, never the symbolic `localhost`/`any`: a unit file takes
# them, but `systemd-run -p` rejects them ("Failed to parse IP address prefix:
# localhost", real systemd 249 and 255), and the pre-check must pass the
# drop-in's exact lines. Exactly 127.0.0.1, never 127/8: the resolver stub at
# 127.0.0.53 stays outside. Every other allowed address is one of the
# controller's, as a /32 or /128: no range, so no resolver, router, bridge or
# link-local neighbour is reachable whatever answers DNS there.
HE_LOOPBACK_ALLOW="127.0.0.1/32 ::1/128"
HE_CHANGED=0
HE_UNRESOLVED=""

# he_write FILE MODE SRC — install only when bytes, mode or owner differ
# (config_unchanged); sets HE_CHANGED=1 when it wrote.
he_same() {
    if [ -n "$HE_STAT_OWNER" ]; then
        config_unchanged "$3" "$1" "$2" "$HE_STAT_OWNER"
    else
        [ -f "$1" ] && cmp -s "$3" "$1"
    fi
}
he_write() {
    he_same "$1" "$2" "$3" && return 0
    # shellcheck disable=SC2086
    install -m "$2" $HE_OWNER_ARGS "$3" "$1"
    HE_CHANGED=1
    return 0
}

# he_props DIR ALLOW — the unit properties of the hold, one per line, with the
# bind sources under DIR. The drop-in and the pre-check both print them from
# here, so what is tested is what is installed.
# he_resolv_target — the file a resolver actually reads for /etc/resolv.conf.
# On Ubuntu it is a symlink into /run/systemd/resolve/ (stub-resolv.conf);
# binding over the link name did not reach readers on real systemd 249/255
# (glibc found no resolv.conf and fell back to 127.0.0.1:53), so the hold
# binds over the link's target. A dangling link or a regular file: itself.
he_resolv_target() {
    _he_rp="${HE_RESOLV_PATH:-/etc/resolv.conf}"
    if [ -L "$_he_rp" ] && _he_rt="$(readlink -f "$_he_rp")" && [ -f "$_he_rt" ]; then
        printf '%s\n' "$_he_rt"
    else
        printf '%s\n' "$_he_rp"
    fi
}

# he_resolv_dir — the directory the hold binds over, when the resolver file
# lives outside /etc (systemd-resolved's /run/systemd/resolve). A bind over a
# FILE detaches when the host replaces that file (every resolver rewrite is a
# rename); a bind over its directory does not. Empty when the file is in /etc
# itself (a plain /etc/resolv.conf: there is no directory to bind, and the
# harness's self-test watches the file bind instead).
he_resolv_dir() {
    _he_d="$(dirname "$(he_resolv_target)")"
    case "$_he_d" in /|"${HE_ETC_DIR:-/etc}"|"${HE_ETC_DIR:-/etc}/") printf '' ;; *) printf '%s\n' "$_he_d" ;; esac
}
# The names the held directory carries: the resolver file itself and the two a
# resolver may read there. Sockets and anything else in it are hidden.
he_resolv_dir_names() {
    { basename "$(he_resolv_target)"; printf '%s\n' resolv.conf stub-resolv.conf; } | LC_ALL=C sort -u
}

he_props() {
    _he_rd="$(he_resolv_dir)"
    printf '%s\n' "IPAddressDeny=0.0.0.0/0 ::/0" "IPAddressAllow=$2" "Environment=NOO_HARNESS_EGRESS_HOLD=1"
    if [ -n "$_he_rd" ]; then
        printf '%s\n' "BindReadOnlyPaths=$1/resolvdir:$_he_rd"
    else
        printf '%s\n' "BindReadOnlyPaths=$1/resolv.conf:$(he_resolv_target)"
    fi
    printf '%s\n' \
        "BindReadOnlyPaths=$1/hosts:/etc/hosts" \
        "BindReadOnlyPaths=$1/nsswitch.conf:/etc/nsswitch.conf" \
        "InaccessiblePaths=-/run/systemd/resolve/io.systemd.Resolve -/run/systemd/resolve/io.systemd.Resolve.Monitor -/run/nscd -/var/run/nscd -/run/dbus/system_bus_socket -/var/run/dbus/system_bus_socket"
}

# he_targets — "host port" per controller URL in the harness env (the same two
# variables he_names reads). Port defaults: https 443, http 80, NATS 4222.
he_targets() {
    [ -f "$HE_ENV" ] || return 0
    for _he_var in NOO_GATEWAY_URL NATS_URL; do
        _he_val="$(sed -n "s/^$_he_var=//p" "$HE_ENV" | tail -1 | tr -d "\"'" | tr ',' ' ')"
        for _he_u in $_he_val; do
            _he_sch="${_he_u%%://*}"; [ "$_he_sch" = "$_he_u" ] && _he_sch=""
            _he_hp="${_he_u#*://}"; _he_hp="${_he_hp%%[/?]*}"; _he_hp="${_he_hp##*@}"
            case "$_he_hp" in ""|\[*) continue ;; esac
            _he_h="$_he_hp"; _he_pt=""
            case "$_he_hp" in *:*) _he_h="${_he_hp%:*}"; _he_pt="${_he_hp##*:}" ;; esac
            case "$_he_pt" in ""|*[!0-9]*)
                _he_pt=4222
                if [ "$_he_var" = NOO_GATEWAY_URL ]; then
                    case "$_he_sch" in http) _he_pt=80 ;; *) _he_pt=443 ;; esac
                fi ;;
            esac
            printf '%s %s\n' "$_he_h" "$_he_pt"
        done
    done | LC_ALL=C sort -u
}

# The pre-check, run INSIDE a transient unit with the hold's own properties:
# every controller name resolves through getent and its port accepts a TCP
# connection within 5 s. One line per target: "ok NAME PORT" / "FAIL NAME PORT WHY".
# A literal IPv4 target is not looked up: it is its own address, and getent
# would look it up IN REVERSE, which the hold's files-only hosts cannot answer
# (a controller URL that is a LAN address never got the hold). Its port must
# still answer under the hold.
HE_CHECK='rc=0
while [ $# -ge 2 ]; do
    n=$1; p=$2; shift 2
    case $n in
        *[!0-9.]*) if ! getent hosts "$n" >/dev/null 2>&1; then echo "FAIL $n $p lookup"; rc=1; continue; fi ;;
    esac
    if timeout 5 bash -c "exec 3<>/dev/tcp/\$0/\$1" "$n" "$p" 2>/dev/null; then echo "ok $n $p"; else echo "FAIL $n $p connect"; rc=1; fi
done
exit $rc'

# he_precheck STAGE_DIR ALLOW — prints nothing on success; on failure prints
# the tag suffix (selfcheck-NAME-PORT or selfcheck-unavailable) and fails.
he_precheck() {
    _he_tg="$(he_targets)"
    [ -n "$_he_tg" ] || return 0
    command -v systemd-run >/dev/null 2>&1 || { echo "selfcheck-unavailable"; return 1; }
    _he_stage="$1"; _he_al="$2"
    set --
    while IFS= read -r _he_l; do set -- "$@" -p "$_he_l"; done < <(he_props "$_he_stage" "$_he_al")
    # shellcheck disable=SC2086
    # The check runs from a FILE in the stage, never as a `bash -c` argument:
    # systemd-run expands %-specifiers in its command line, and since v254
    # $VAR / ${VAR} too, which would rewrite the script before bash sees it.
    # The stage is under /run (not /tmp): DynamicUser= implies PrivateTmp=, so
    # the transient unit could not see a /tmp stage.
    printf '%s\n' "$HE_CHECK" > "$_he_stage/check.sh"; chmod 0644 "$_he_stage/check.sh"
    _he_o="$(timeout 30 systemd-run --wait --pipe --quiet --collect -p DynamicUser=yes "$@" /bin/bash "$_he_stage/check.sh" $_he_tg 2>&1)" || true
    _he_f="$(printf '%s\n' "$_he_o" | awk '$1 == "FAIL" {print $2 "-" $3; exit}')"
    if [ -n "$_he_f" ]; then echo "selfcheck-$_he_f"; return 1; fi
    # Every target must have said ok: silence or noise is "unavailable", never a pass.
    if [ "$(printf '%s\n' "$_he_o" | grep -c '^ok ')" != "$(printf '%s\n' "$_he_tg" | grep -c .)" ]; then
        # Say what systemd-run said, so the cause is never hidden (its output is
        # the targets and systemd's own errors; nothing secret).
        echo "noo-apply: harness-egress: pre-check output: $(printf '%s' "$_he_o" | head -5 | tr -c '[:print:]\n' ' ' | tr '\n' '|' | cut -c1-400)" >&2
        echo "selfcheck-unavailable"; return 1
    fi
    return 0
}

# he_names — the hosts of NOO_GATEWAY_URL and NATS_URL in the harness env,
# one per line: scheme, userinfo, port and path stripped, comma lists split;
# literal IPs and localhost skipped.
he_names() {
    [ -f "$HE_ENV" ] || return 0
    sed -n -e 's/^NOO_GATEWAY_URL=//p' -e 's/^NATS_URL=//p' "$HE_ENV" | tr -d "\"'" | tr ',' '\n' \
        | sed -e 's#^[A-Za-z][A-Za-z0-9+.-]*://##' -e 's#[/?].*$##' -e 's#^.*@##' -e 's#:[0-9]*$##' \
        | while IFS= read -r _n; do
            case "$_n" in
                ""|localhost|\[*|*:*) continue ;;
            esac
            printf '%s\n' "$_n" | grep -qE '^[0-9]+(\.[0-9]+){3}$' && continue
            printf '%s\n' "$_n" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' || continue
            printf '%s\n' "$_n"
        done | LC_ALL=C sort -u
}

# he_v4_int A.B.C.D — the address as an integer; nothing (and failure) if malformed.
he_v4_int() {
    _he_o="$(printf '%s' "$1" | awk -F. 'NF == 4 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ && $1 < 256 && $2 < 256 && $3 < 256 && $4 < 256 {print (($1 * 256 + $2) * 256 + $3) * 256 + $4}')"
    [ -n "$_he_o" ] || return 1
    printf '%s\n' "$_he_o"
}

# he_render_hosts NAMES_FILE OUT — the hosts file. Appends every address it
# writes to $HE_EXTRA (each becomes an allowed /32 or /128) and unresolvable
# names to HE_UNRESOLVED.
he_render_hosts() {
    _he_names="$(cat "$1")"
    {
        printf '# Rendered by noo-apply at %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf '# names: %s\n' "$(printf '%s' "$_he_names" | tr '\n' ' ' | sed 's/ *$//')"
        printf '127.0.0.1 localhost\n::1 localhost\n'
        printf '127.0.1.1 %s\n' "$(hostname 2>/dev/null || echo localhost)"
        for _he_n in $_he_names; do
            _he_addrs="$(getent ahosts "$_he_n" 2>/dev/null | awk '{print $1}' | sed 's/^::ffff:\([0-9.]*\)$/\1/' | LC_ALL=C sort -u)" || _he_addrs=""
            if [ -z "$_he_addrs" ]; then
                HE_UNRESOLVED="$HE_UNRESOLVED $_he_n"
                continue
            fi
            for _he_ad in $_he_addrs; do
                printf '%s %s\n' "$_he_ad" "$_he_n"
                printf '%s\n' "$_he_ad" >> "$HE_EXTRA"
            done
        done
    } > "$2"
}

# he_probe — does this systemd really hold a unit off the network? A
# transient unit with IPAddressDeny=any tries a TEST-NET-1 address: only
# EPERM ("Operation not permitted") proves the kernel-side filter. Prints
# the tag and nothing else. Absent, old, failing or timing out is
# UNENFORCED:<reason>, never enforced.
he_probe() {
    command -v systemd-run >/dev/null 2>&1 || { printf '%s\n' " harness-egress=UNENFORCED:systemd-run-missing"; return 0; }
    # The canary is 127.0.0.2:9: loopback (no packet ever leaves the host),
    # outside the allowlist (only 127.0.0.1 of 127/8 is allowed), with nothing
    # listening. Not enforced: the kernel answers RST at once ("Connection
    # refused"). Enforced: the SYN is dropped, and TCP surfaces that as EPERM
    # or, as on real systemd 249/255 (run 43255181333), a timeout. A TEST-NET
    # target cannot tell the two apart (it times out either way). The argv has
    # no $ or %: systemd-run would expand them.
    _he_out="$(timeout 15 systemd-run --wait --pipe --quiet --collect -p 'IPAddressDeny=0.0.0.0/0 ::/0' -p 'IPAddressAllow=127.0.0.1/32 ::1/128' -p DynamicUser=yes \
        /bin/bash -c 'if timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.2/9"; then echo CONNECTED; else echo NOTCONNECTED; fi' 2>&1)"
    case "$_he_out" in
        *"Connection refused"*)          printf '%s\n' " harness-egress=UNENFORCED:not-denied" ;;
        *CONNECTED*) case "$_he_out" in
            *NOTCONNECTED*)              printf '%s\n' " harness-egress=enforced" ;;
            *)                           printf '%s\n' " harness-egress=UNENFORCED:connected" ;;
        esac ;;
        *)                               printf '%s\n' " harness-egress=UNENFORCED:probe-$(printf '%s' "$_he_out" | head -1 | tr -c 'A-Za-z0-9.-' '-' | cut -c1-40)" ;;
    esac
}

# harness_egress_apply — render, then (when anything changed) daemon-reload and
# ask for the harness restart through the existing need_harness_restart path.
harness_egress_apply() {
    HE_CHANGED=0; HE_UNRESOLVED=""
    _he_tmp="$(mktemp -d "${HE_STAGE_PARENT:-/run}/noo-he-stage.XXXXXX")"; chmod 0755 "$_he_tmp"
    HE_EXTRA="$_he_tmp/extra"; : > "$HE_EXTRA"

    printf '%s\n' "# Rendered by noo-apply: the harness resolves nothing on the internet (docs/security/telemetry.md)." \
        "nameserver $HE_RESOLVER_ADDR" "options timeout:1 attempts:1" > "$_he_tmp/resolv.conf"
    if [ -f "$HE_NSSWITCH_SRC" ]; then
        awk 'BEGIN{d=0} /^[[:space:]]*hosts:/ {if (!d) print "hosts: files"; d=1; next} {print} END{if (!d) print "hosts: files"}' \
            "$HE_NSSWITCH_SRC" > "$_he_tmp/nsswitch.conf"
    else
        printf 'passwd: files\ngroup: files\nshadow: files\nhosts: files\n' > "$_he_tmp/nsswitch.conf"
    fi
    he_names > "$_he_tmp/names"
    he_render_hosts "$_he_tmp/names" "$_he_tmp/hosts"
    # A controller URL that is a literal IPv4 address names nothing to resolve:
    # allow the address itself, as a name resolving to it would be.
    he_targets | while read -r _he_h _he_p; do
        case "$_he_h" in ""|*[!0-9.]*) continue ;; esac
        he_v4_int "$_he_h" >/dev/null || continue
        printf '%s\n' "$_he_h"
    done >> "$HE_EXTRA"
    # The held resolver directory (systemd-resolved hosts): the same held
    # resolv.conf under every name a resolver reads there.
    rm -rf -- "${_he_tmp:?}/resolvdir"; mkdir -m 755 "$_he_tmp/resolvdir"
    for _he_rn in $(he_resolv_dir_names); do cp "$_he_tmp/resolv.conf" "$_he_tmp/resolvdir/$_he_rn"; done
    # The timestamp line alone is not a change: keep the installed header.
    if [ -f "$HE_NET_DIR/hosts" ] && [ "$(sed 1d "$_he_tmp/hosts")" = "$(sed 1d "$HE_NET_DIR/hosts")" ]; then
        cp "$HE_NET_DIR/hosts" "$_he_tmp/hosts"
    fi

    _he_allow="$HE_LOOPBACK_ALLOW"
    while IFS= read -r _he_x; do
        [ -n "$_he_x" ] || continue
        case "$_he_x" in *:*) _he_allow="$_he_allow $_he_x/128" ;; *) _he_allow="$_he_allow $_he_x/32" ;; esac
    done < "$HE_EXTRA"
    # shellcheck disable=SC2086
    _he_allow="$(printf '%s\n' $_he_allow | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/ *$//')"
    # The allowed addresses, one per line, for the harness's own self-test: it
    # asks each for DNS every minute, and an answer means not held.
    # shellcheck disable=SC2086
    printf '%s\n' $_he_allow | sed 's#/[0-9]*$##' > "$_he_tmp/allow"
    {
        printf '%s\n' "# Rendered by noo-apply: the harness and every CLI it launches reach only loopback and" \
            "# the controller's addresses, and cannot resolve internet names (docs/security/telemetry.md)." \
            "[Service]"
        he_props "$HE_NET_DIR" "$_he_allow"
        printf '%s\n' "RuntimeDirectory=noo-harness" "RuntimeDirectoryMode=0755"
    } > "$_he_tmp/dropin"
    # Staging copy of the three files, where the pre-check binds them from.
    chmod 755 "$_he_tmp"
    he_pending=0
    he_same "$HE_NET_DIR/resolv.conf" 644 "$_he_tmp/resolv.conf" || he_pending=1
    he_same "$HE_NET_DIR/hosts" 644 "$_he_tmp/hosts" || he_pending=1
    he_same "$HE_NET_DIR/nsswitch.conf" 644 "$_he_tmp/nsswitch.conf" || he_pending=1
    he_same "$HE_DROPIN" 644 "$_he_tmp/dropin" || he_pending=1
    he_same "$HE_NET_DIR/allow" 644 "$_he_tmp/allow" || he_pending=1
    for _he_rn in $(he_resolv_dir_names); do
        he_same "$HE_NET_DIR/resolvdir/$_he_rn" 644 "$_he_tmp/resolvdir/$_he_rn" || he_pending=1
    done
    chmod 644 "$_he_tmp/resolv.conf" "$_he_tmp/hosts" "$_he_tmp/nsswitch.conf" "$_he_tmp/allow" "$_he_tmp"/resolvdir/*
    if [ "$he_pending" = 1 ]; then
        if ! _he_why="$(he_precheck "$_he_tmp" "$_he_allow")"; then
            # Which address failed, read from the staged hosts file before the
            # stage is removed below.
            _he_fn="${_he_why#selfcheck-}"; _he_fn="${_he_fn%-*}"
            _he_fa="$(awk -v n="$_he_fn" '$2 == n {print $1}' "$_he_tmp/hosts" 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')"
            _he_had=0
            { [ -e "$HE_DROPIN" ] || [ -e "$HE_NET_DIR" ]; } && _he_had=1
            harness_egress_remove
            case "${_he_tmp:?}" in */noo-he-stage.??????) rm -rf -- "$_he_tmp" ;; esac
            case "$_he_why" in
                selfcheck-unavailable) _he_how="the pre-check could not run under the hold (no systemd-run here) or answered nothing" ;;
                *) _he_how="a controller name did not resolve or its port did not answer under the hold: ${_he_fn} at ${_he_fa:-$_he_fn} (allowed: $_he_allow)" ;;
            esac
            echo "noo-apply: harness-egress: the hold was NOT applied ($_he_why: $_he_how); the harness runs unrestricted and codex placements are refused" >&2
            if [ "$_he_had" = 1 ]; then need_harness_restart=1; applied="$applied harness-egress-files"; fi
            applied="$applied harness-egress=UNENFORCED:$_he_why"
            return 0
        fi
    fi

    # shellcheck disable=SC2086
    install -d -m 755 $HE_OWNER_ARGS "$HE_NET_DIR" "$HE_DROPIN_DIR"
    he_write "$HE_NET_DIR/resolv.conf" 644 "$_he_tmp/resolv.conf"
    he_write "$HE_NET_DIR/hosts" 644 "$_he_tmp/hosts"
    he_write "$HE_NET_DIR/nsswitch.conf" 644 "$_he_tmp/nsswitch.conf"
    he_write "$HE_NET_DIR/allow" 644 "$_he_tmp/allow"
    # shellcheck disable=SC2086
    install -d -m 755 $HE_OWNER_ARGS "$HE_NET_DIR/resolvdir"
    for _he_rn in $(he_resolv_dir_names); do
        he_write "$HE_NET_DIR/resolvdir/$_he_rn" 644 "$_he_tmp/resolvdir/$_he_rn"
    done
    he_write "$HE_DROPIN" 644 "$_he_tmp/dropin"
    case "${_he_tmp:?}" in */noo-he-stage.??????) rm -rf -- "$_he_tmp" ;; esac
    if [ "$HE_CHANGED" = 1 ]; then
        systemctl daemon-reload 2>/dev/null || true
        need_harness_restart=1
        applied="$applied harness-egress-files"
    fi
    for _he_u in $HE_UNRESOLVED; do
        echo "noo-apply: harness-egress: '$_he_u' does not resolve here; the harness hosts file omits it and the harness cannot reach it until it does" >&2
        applied="$applied harness-egress=UNRESOLVED:$_he_u"
    done
    applied="$applied$(he_probe)"
}

# harness_egress_remove — teardown: the drop-in and the rendered directory.
harness_egress_remove() {
    rm -f -- "${HE_DROPIN:?}"
    rmdir -- "${HE_DROPIN_DIR:?}" 2>/dev/null || true
    # Exact target only: a directory named harness-net, never an empty or
    # unexpected value (this runs as root).
    case "${HE_NET_DIR:?}" in */harness-net) rm -rf -- "$HE_NET_DIR" ;; *) echo "noo-apply: harness-egress: refusing to remove '$HE_NET_DIR'" >&2 ;; esac
    systemctl daemon-reload 2>/dev/null || true
}
# END harness_egress

# BEGIN agent_protect
# The node agent's unit gets a filesystem hold (proposal 61 §7a):
#   /etc/systemd/system/noo-node-agent.service.d/50-noomesh-protect.conf
# ProtectSystem=strict, PrivateTmp=yes, ProtectHome=read-only, and one
# ReadWritePaths= line per directory the agent measurably writes: its state
# dir (staging and spool are fixed paths under /var/lib/noo-node-agent, so it
# is listed even when NOO_AGENT_STATE moves the rest), NOO_AGENT_STATE, the
# declared data roots, each NOO_HOST_ROOTS element, and exactly
# /var/lib/docker/containers (the agent truncates container logs).
#
# The paths come from the STAGED agent-env, which signing.key signs, not the
# release. So what is rendered from it stays config and never becomes root
# code:
#   * the directive names are fixed here; a value only ever fills a
#     ReadWritePaths= path;
#   * every value must be a normalised absolute path of [A-Za-z0-9._@+/-]
#     (no whitespace, newline, CR, %, quote, backslash, `.`/`..` component,
#     `//` or trailing `/`), and must not be, contain, or sit below a path
#     the hold exists to protect (AP_DENY_TREES; /home only exactly), checked
#     on the literal path and on where it resolves;
#   * ONE bad value refuses the WHOLE drop-in: the installed one (or none) is
#     left exactly as it was, one line names the KEY (never its value), and
#     nothing is reloaded or restarted. A value is never rewritten into
#     another.
# A path that exists is listed bare; a missing one with `-` (systemd's
# "ignore if missing": a bare missing path fails the unit's start).
# /var/lib/docker/containers is always `-`. The order is fixed (state dir,
# NOO_AGENT_STATE, AP_ROOT_KEYS in order, NOO_HOST_ROOTS in order, docker
# logs), first occurrence wins, so an unchanged env renders unchanged bytes.
# A change installs 0644 root:root, daemon-reloads, and sets need_restart:
# the agent restarts once, at the end, through the agent-env block's path.
# AGENT_DROPIN_DIR / AP_OWNER_ARGS / AP_STAT_OWNER are seams for the
# unprivileged test (tests/test_agent_protect_apply.py), as HE_* are.
AGENT_DROPIN_DIR="${AGENT_DROPIN_DIR:-/etc/systemd/system/noo-node-agent.service.d}"
AGENT_DROPIN="$AGENT_DROPIN_DIR/50-noomesh-protect.conf"
AP_OWNER_ARGS="${AP_OWNER_ARGS--o root -g root}"   # empty in tests (not root)
AP_STAT_OWNER="${AP_STAT_OWNER-root:root}"
AP_STATE_DIR=/var/lib/noo-node-agent
AP_DOCKER_LOGS=/var/lib/docker/containers
AP_ROOT_KEYS="NOO_DATA_ROOT MODELS_DIR HF_CACHE_DIR OLLAMA_DATA_DIR NOO_SKILLS_HOST_DIR"
# NOO_HOST_ROOTS is split as the agent splits it: filepath.SplitList (':'
# on Linux), empty elements skipped (node-agent-go/internal/docker/hostroots.go).
AP_HOST_ROOTS_MAX=16
# Denied as the path itself, anything below it, or anything above it (a
# parent would cover it). /bin /sbin /lib* are /usr on a merged-/usr host.
AP_DENY_TREES="/etc /usr /boot /root /var/lib/docker /bin /sbin /lib /lib32 /lib64 /libx32"
# Denied as the path itself or anything above it; BELOW is allowed (a data
# root under /home is a real layout, and ProtectHome needs it listed).
AP_DENY_EXACT="/home"
# The read-only `systemctl show` checks of agent_protect_rereport are bounded
# (seconds), as this script bounds its other probes with `timeout`, which it
# assumes exists. A test sets it shorter after sourcing the block.
AP_SHOW_TIMEOUT=10
AP_CHANGED=0
AP_BAD_KEY=""
AP_PATHS=""

# ap_env_value FILE KEY — KEY's value, read the way the agent-env block reads
# its roots (last line wins).
ap_env_value() {
    grep -E "^$2=" "$1" | tail -1 | cut -d= -f2- || true
}

# ap_denied PATH — 0 when PATH is, contains or (for a tree) sits below a
# protected path. The one exception under /var/lib/docker is exactly
# $AP_DOCKER_LOGS.
ap_denied() {
    [ "$1" = / ] && return 0
    for _ap_d in $AP_DENY_TREES; do
        case "$_ap_d/" in "$1"/*) return 0 ;; esac
        case "$1" in "$_ap_d"/*) [ "$1" = "$AP_DOCKER_LOGS" ] || return 0 ;; esac
    done
    for _ap_d in $AP_DENY_EXACT; do
        case "$_ap_d/" in "$1"/*) return 0 ;; esac
    done
    return 1
}

# ap_path_ok PATH — the shape rule, then the deny list on the literal path
# and on the path it resolves to.
ap_path_ok() {
    case "$1" in /?*) ;; *) return 1 ;; esac
    case "$1" in *[!A-Za-z0-9._@+/-]*) return 1 ;; esac
    case "$1" in *//*|*/./*|*/../*|*/.|*/..|*/) return 1 ;; esac
    ap_denied "$1" && return 1
    _ap_real="$(realpath -m -- "$1" 2>/dev/null)" || return 1
    [ -n "$_ap_real" ] || return 1
    ap_denied "$_ap_real" && return 1
    return 0
}

# ap_add KEY PATH — validate and append (first occurrence wins); on a bad
# value set AP_BAD_KEY and fail.
ap_add() {
    ap_path_ok "$2" || { AP_BAD_KEY="$1"; return 1; }
    case "
$AP_PATHS
" in *"
$2
"*) return 0 ;; esac
    AP_PATHS="${AP_PATHS:+$AP_PATHS
}$2"
}

# ap_collect ENV — every path the agent writes, or fail naming the first bad key.
ap_collect() {
    AP_PATHS=""; AP_BAD_KEY=""
    ap_add AP_STATE_DIR "$AP_STATE_DIR" || return 1
    _ap_v="$(ap_env_value "$1" NOO_AGENT_STATE)"
    [ -z "$_ap_v" ] || ap_add NOO_AGENT_STATE "$_ap_v" || return 1
    for _ap_k in $AP_ROOT_KEYS; do
        _ap_v="$(ap_env_value "$1" "$_ap_k")"
        [ -z "$_ap_v" ] || ap_add "$_ap_k" "$_ap_v" || return 1
    done
    _ap_rest="$(ap_env_value "$1" NOO_HOST_ROOTS)"
    _ap_n=0
    while [ -n "$_ap_rest" ]; do
        case "$_ap_rest" in
            *:*) _ap_e="${_ap_rest%%:*}"; _ap_rest="${_ap_rest#*:}" ;;
            *)   _ap_e="$_ap_rest"; _ap_rest="" ;;
        esac
        [ -n "$_ap_e" ] || continue
        _ap_n=$((_ap_n + 1))
        [ "$_ap_n" -le "$AP_HOST_ROOTS_MAX" ] || { AP_BAD_KEY=NOO_HOST_ROOTS; return 1; }
        ap_add NOO_HOST_ROOTS "$_ap_e" || return 1
    done
    ap_add AP_DOCKER_LOGS "$AP_DOCKER_LOGS" || return 1
    return 0
}

# ap_render — the drop-in from AP_PATHS: fixed lines, then one
# ReadWritePaths= per path.
ap_render() {
    printf '%s\n' "# Rendered by noo-apply from the agent env: the node agent writes only where it must." \
        "[Service]" "ProtectSystem=strict" "PrivateTmp=yes" "ProtectHome=read-only"
    while IFS= read -r _ap_p; do
        [ -n "$_ap_p" ] || continue
        if [ "$_ap_p" = "$AP_DOCKER_LOGS" ] || [ ! -e "$_ap_p" ]; then
            printf 'ReadWritePaths=-%s\n' "$_ap_p"
        else
            printf 'ReadWritePaths=%s\n' "$_ap_p"
        fi
    done <<AP_EOF
$AP_PATHS
AP_EOF
}

# ap_same INSTALLED CANDIDATE — bytes, mode 644 and owner (config_unchanged).
ap_same() {
    if [ -n "$AP_STAT_OWNER" ]; then
        config_unchanged "$2" "$1" 644 "$AP_STAT_OWNER"
    else
        [ -f "$1" ] && cmp -s "$2" "$1"
    fi
}

# agent_protect_apply ENV — render from the staged agent-env; on a change,
# install, daemon-reload and ask for the agent restart (need_restart).
agent_protect_apply() {
    AP_CHANGED=0
    # No systemd here (a Mac's launchd, a container without systemd as PID 1):
    # there is no unit to hold, so nothing is written.
    [ -d "${AP_SYSTEMD_DIR:-/run/systemd/system}" ] || return 0
    if ! ap_collect "$1"; then
        echo "noo-apply: agent-protect: REFUSED — $AP_BAD_KEY is not a path the agent may be allowed to write; the drop-in is left as it was" >&2
        applied="$applied agent-protect=REFUSED:$AP_BAD_KEY"
        return 0
    fi
    # The applied line ALWAYS says how many paths the hold leaves writable
    # (`agent-protect=N`, or `=unchanged:N`), so the node's last apply report
    # carries the hold's state for `noo cluster verify`'s agent protect row,
    # not only the apply that changed it.
    _ap_cnt="$(printf '%s\n' "$AP_PATHS" | grep -c .)"
    _ap_tmp="$(mktemp)"
    ap_render > "$_ap_tmp"
    if ap_same "$AGENT_DROPIN" "$_ap_tmp"; then
        rm -f -- "$_ap_tmp"
        applied="$applied agent-protect=unchanged:$_ap_cnt"
        return 0
    fi
    # shellcheck disable=SC2086
    install -d -m 755 $AP_OWNER_ARGS "$AGENT_DROPIN_DIR"
    # shellcheck disable=SC2086
    install -m 644 $AP_OWNER_ARGS "$_ap_tmp" "$AGENT_DROPIN"
    rm -f -- "$_ap_tmp"
    AP_CHANGED=1
    systemctl daemon-reload 2>/dev/null || true
    need_restart=1
    applied="$applied agent-protect=$_ap_cnt"
}

# agent_protect_rereport ENV — REPORT ONLY, for a bundle that carries no
# agent-env (a certificate or single-kind push). The applied line of such a
# bundle replaces the node's one status row, so without this the hold the node
# has reads as unknown to `noo cluster verify`. Render what the INSTALLED env
# calls for, with the same renderer as agent_protect_apply, and say
# `agent-protect=unchanged:N` ONLY when the installed drop-in is exactly that
# (bytes, mode 644, owner) AND systemd has it loaded: `systemctl show` says
# the unit needs no daemon-reload and ProtectSystem is what the drop-in sets
# (each call bounded by `timeout $AP_SHOW_TIMEOUT`; a timeout reads as no).
# Anything else (no systemd or systemctl, env or drop-in missing or unreadable,
# a bad value, any difference, any other answer) says NOTHING: never a claim
# of a hold that is not proved. It writes no file, installs nothing, runs no
# systemctl verb but `show`, and never asks for a restart. A data directory
# created after the drop-in was rendered makes it differ (a bare path becomes
# listed with `-` or the reverse), so the tag is then withheld until the next
# full bundle.
agent_protect_rereport() {
    [ -d "${AP_SYSTEMD_DIR:-/run/systemd/system}" ] || return 0
    [ -f "$1" ] && [ -r "$1" ] || return 0
    [ -f "$AGENT_DROPIN" ] && [ -r "$AGENT_DROPIN" ] || return 0
    command -v systemctl >/dev/null 2>&1 || return 0
    ap_collect "$1" || return 0
    if [ -n "$AP_STAT_OWNER" ]; then
        [ "$(stat -c '%a %U:%G' "$AGENT_DROPIN" 2>/dev/null)" = "644 $AP_STAT_OWNER" ] || return 0
    fi
    _ar_want="$(ap_render; printf x)" || return 0
    _ar_have="$(cat -- "$AGENT_DROPIN"; printf x)" || return 0
    [ "$_ar_want" = "$_ar_have" ] || return 0
    _ar_ps="$(printf '%s\n' "$_ar_want" | sed -n 's/^ProtectSystem=//p' | head -1)"
    [ -n "$_ar_ps" ] || return 0
    [ "$(timeout "$AP_SHOW_TIMEOUT" systemctl show -p NeedDaemonReload --value noo-node-agent.service 2>/dev/null)" = "no" ] || return 0
    [ "$(timeout "$AP_SHOW_TIMEOUT" systemctl show -p ProtectSystem --value noo-node-agent.service 2>/dev/null)" = "$_ar_ps" ] || return 0
    _ar_cnt="$(printf '%s\n' "$AP_PATHS" | grep -c .)" || return 0
    applied="$applied agent-protect=unchanged:$_ar_cnt"
}

# agent_protect_remove — teardown: the drop-in, and its directory if empty.
agent_protect_remove() {
    rm -f -- "${AGENT_DROPIN:?}"
    rmdir -- "${AGENT_DROPIN_DIR:?}" 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
}
# END agent_protect

# BEGIN netns_unit
# noo-netns-restore.service (i907 step 1b): the controller's self-node renders
# and installs it, so a roll needs no sudo for it. The unit runs, after every
# dockerd start, the install's scripts/noo-netns-restore.sh AS THE INSTALL
# OWNER (noo-cli netns_unit.rs explains why it exists).
#
# The unit text is a template in THIS file (release-listed as `applier`, i908).
# The `netns-unit` kind carries two parameters and nothing else:
#   user=<the install owner>
#   root=<the install root, absolute>
# signing.key alone vouches for them, so they are judged here and can only
# fill User= and the path in ExecStart=:
#   * exactly those two lines, each once; any other line (a newline plus
#     `ExecStartPre=`) refuses the kind;
#   * user: [A-Za-z0-9._-], at most 32, not starting with `-` or `.`, an
#     account this host has, and never root or another uid 0: a bundle never
#     makes root run a script;
#   * root: a normalised absolute path of [A-Za-z0-9._@+/-] (so no space,
#     newline, %, quote or backslash), at most 200, not a symlink, a
#     directory owned by that user, with scripts/noo-netns-restore.sh a
#     regular file (not a link) owned by that user. The unit then runs, as
#     U, only a file U owns: nothing U could not run already.
# A refusal is one line naming the field (never its value), `netns-unit=
# REFUSED:<field>` on the applied line, and the installed unit (or none) left
# exactly as it was. A change installs 0644 root:root, daemon-reloads and
# enables (WantedBy=docker.service), as the CLI's sudo install did. Unchanged
# bytes, mode, owner and enabled: `netns-unit=unchanged`, nothing run.
# NETNS_UNIT_DIR / NU_OWNER_ARGS / NU_STAT_OWNER / NU_SYSTEMD_DIR are seams
# for the unprivileged test (tests/test_netns_unit_apply.py).
NETNS_UNIT_NAME=noo-netns-restore.service
NETNS_UNIT_DIR="${NETNS_UNIT_DIR:-/etc/systemd/system}"
NETNS_UNIT="$NETNS_UNIT_DIR/$NETNS_UNIT_NAME"
NU_OWNER_ARGS="${NU_OWNER_ARGS--o root -g root}"   # empty in tests (not root)
NU_STAT_OWNER="${NU_STAT_OWNER-root:root}"
NU_USER=""; NU_ROOT=""; NU_BAD=""

# nu_parse FILE — NU_USER and NU_ROOT from the payload, or NU_BAD names why not.
nu_parse() {
    NU_USER=""; NU_ROOT=""; NU_BAD=""
    _nu_u=0; _nu_r=0
    while IFS= read -r _nu_l || [ -n "$_nu_l" ]; do
        case "$_nu_l" in
            user=*) _nu_u=$((_nu_u + 1)); NU_USER="${_nu_l#user=}" ;;
            root=*) _nu_r=$((_nu_r + 1)); NU_ROOT="${_nu_l#root=}" ;;
            *) NU_BAD=shape; return 1 ;;
        esac
    done < "$1"
    [ "$_nu_u" = 1 ] && [ "$_nu_r" = 1 ] || { NU_BAD=shape; return 1; }
    return 0
}

# nu_user_ok — the owner: a plain name this host knows, never uid 0.
nu_user_ok() {
    case "$NU_USER" in ''|-*|.*|*[!A-Za-z0-9._-]*) NU_BAD=user; return 1 ;; esac
    [ "${#NU_USER}" -le 32 ] || { NU_BAD=user; return 1; }
    _nu_uid="$(id -u "$NU_USER" 2>/dev/null)" || { NU_BAD=user; return 1; }
    case "$_nu_uid" in ''|*[!0-9]*|0) NU_BAD=user; return 1 ;; esac
    return 0
}

# nu_root_ok — the install root: shape, then what the host says about it.
nu_root_ok() {
    case "$NU_ROOT" in /?*) ;; *) NU_BAD=root; return 1 ;; esac
    case "$NU_ROOT" in *[!A-Za-z0-9._@+/-]*) NU_BAD=root; return 1 ;; esac
    case "$NU_ROOT" in *//*|*/./*|*/../*|*/.|*/..|*/) NU_BAD=root; return 1 ;; esac
    [ "${#NU_ROOT}" -le 200 ] || { NU_BAD=root; return 1; }
    [ -d "$NU_ROOT" ] && [ ! -L "$NU_ROOT" ] || { NU_BAD=root; return 1; }
    [ "$(stat -c %u "$NU_ROOT" 2>/dev/null)" = "$_nu_uid" ] || { NU_BAD=root-owner; return 1; }
    _nu_s="$NU_ROOT/scripts/noo-netns-restore.sh"
    [ -f "$_nu_s" ] && [ ! -L "$_nu_s" ] || { NU_BAD=script; return 1; }
    [ "$(stat -c %u "$_nu_s" 2>/dev/null)" = "$_nu_uid" ] || { NU_BAD=script-owner; return 1; }
    return 0
}

# nu_render — the unit: byte for byte noo-cli's netns_unit::render for a
# non-root owner (tests/test_netns_unit_apply.py holds them equal).
nu_render() {
    printf '%s\n' \
        "[Unit]" \
        "Description=noomesh: start the containers that join another's network after dockerd starts" \
        "After=docker.service" \
        "PartOf=docker.service" \
        "" \
        "[Service]" \
        "Type=oneshot" \
        "RemainAfterExit=yes" \
        "User=$NU_USER" \
        "ExecStart=/bin/bash \"$NU_ROOT/scripts/noo-netns-restore.sh\"" \
        "" \
        "[Install]" \
        "WantedBy=docker.service"
}

# nu_same INSTALLED CANDIDATE — bytes, mode 644 and owner (config_unchanged).
nu_same() {
    if [ -n "$NU_STAT_OWNER" ]; then
        config_unchanged "$2" "$1" 644 "$NU_STAT_OWNER"
    else
        [ -f "$1" ] && cmp -s "$2" "$1"
    fi
}

# netns_unit_apply PAYLOAD — render, compare, install on a change, enable.
netns_unit_apply() {
    # No systemd (a container without it as PID 1): nothing to install;
    # noo-hostd's boot-restore runs the script at boot there.
    if [ ! -d "${NU_SYSTEMD_DIR:-/run/systemd/system}" ]; then
        applied="$applied netns-unit=no-systemd"
        return 0
    fi
    if ! nu_parse "$1" || ! nu_user_ok || ! nu_root_ok; then
        echo "noo-apply: netns-unit: REFUSED — $NU_BAD is not a value the unit may carry; $NETNS_UNIT_NAME is left as it was" >&2
        logger -t noo-apply "REFUSED netns-unit: $NU_BAD" 2>/dev/null || true
        applied="$applied netns-unit=REFUSED:$NU_BAD"
        return 0
    fi
    _nu_tmp="$(mktemp)"
    nu_render > "$_nu_tmp"
    if nu_same "$NETNS_UNIT" "$_nu_tmp" && systemctl is-enabled --quiet "$NETNS_UNIT_NAME" 2>/dev/null; then
        rm -f -- "$_nu_tmp"
        applied="$applied netns-unit=unchanged"
        return 0
    fi
    if ! nu_same "$NETNS_UNIT" "$_nu_tmp"; then
        # shellcheck disable=SC2086
        install -m 644 $NU_OWNER_ARGS "$_nu_tmp" "$NETNS_UNIT"
        systemctl daemon-reload 2>/dev/null || true
    fi
    rm -f -- "$_nu_tmp"
    if ! systemctl enable "$NETNS_UNIT_NAME" >/dev/null 2>&1; then
        echo "noo-apply: netns-unit: $NETNS_UNIT_NAME is installed but systemctl enable failed" >&2
        applied="$applied netns-unit=NOT-ENABLED"
        return 0
    fi
    applied="$applied netns-unit"
}

# netns_unit_remove — teardown: disable, delete, reload.
netns_unit_remove() {
    [ -e "$NETNS_UNIT" ] || return 0
    systemctl disable "$NETNS_UNIT_NAME" >/dev/null 2>&1 || true
    rm -f -- "${NETNS_UNIT:?}"
    systemctl daemon-reload 2>/dev/null || true
}
# END netns_unit

# BEGIN fetch_unit_timeout
# noo-fetch.service's start timeout (i1160 risk 4). The unit is a oneshot with
# no start timeout by default, so a hung run stayed activating and its timer
# never fired again. prep-host writes TimeoutStartSec into the unit on a fresh
# install; a node enrolled before that gets it here, as a fixed drop-in this
# applier renders itself (release-listed as `applier`, i908). No kind carries
# it and nothing in a bundle changes a byte of it:
#   /etc/systemd/system/noo-fetch.service.d/10-timeout.conf
# Written when absent or different (bytes, 0644, root:root), then
# daemon-reload. Never a start, stop or restart: noo-fetch.service is the unit
# this apply runs in.
# A daemon-reload re-reads the unit of the RUNNING fetch too, and systemd then
# counts the new start timeout from when that run started. So the drop-in is
# written only while this run is younger than FETCH_RELOAD_MAX_AGE_S (an hour
# or more is left for the rest of this apply), or when noo-fetch.service is not
# starting at all (an apply run by hand). An older run, or one whose age cannot
# be read, writes nothing and says so; the next run writes it. Only where
# systemd runs and noo-fetch.service is installed. FETCH_UNIT_DIR /
# FT_OWNER_ARGS / FT_STAT_OWNER / FT_SYSTEMD_DIR are seams for the unprivileged
# test (tests/test_apply_fetch_unit_timeout.py).
FETCH_UNIT_NAME=noo-fetch.service
FETCH_UNIT_DIR="${FETCH_UNIT_DIR:-/etc/systemd/system}"
FETCH_DROPIN_DIR="$FETCH_UNIT_DIR/$FETCH_UNIT_NAME.d"
FETCH_DROPIN="$FETCH_DROPIN_DIR/10-timeout.conf"
FETCH_TIMEOUT_S=7200
FETCH_RELOAD_MAX_AGE_S=3600
FT_OWNER_ARGS="${FT_OWNER_ARGS--o root -g root}"   # empty in tests (not root)
FT_STAT_OWNER="${FT_STAT_OWNER-root:root}"

# ft_render — the drop-in, fixed.
ft_render() {
    printf '%s\n' "# Written by noo-apply: a stalled bundle pull ends, and the timer runs again." \
        "[Service]" "TimeoutStartSec=$FETCH_TIMEOUT_S"
}

# ft_same INSTALLED CANDIDATE — bytes, mode 644 and owner (config_unchanged).
ft_same() {
    if [ -n "$FT_STAT_OWNER" ]; then
        config_unchanged "$2" "$1" 644 "$FT_STAT_OWNER"
    else
        [ -f "$1" ] && cmp -s "$2" "$1"
    fi
}

# ft_run_age — seconds the running start of noo-fetch.service has taken; 0
# when it is not starting; nothing when that cannot be read.
ft_run_age() {
    _ft_state="$(systemctl show -p ActiveState --value "$FETCH_UNIT_NAME" 2>/dev/null)" || return 0
    [ -n "$_ft_state" ] || return 0
    [ "$_ft_state" = activating ] || { echo 0; return 0; }
    _ft_pid="$(systemctl show -p MainPID --value "$FETCH_UNIT_NAME" 2>/dev/null)" || return 0
    case "$_ft_pid" in ''|*[!0-9]*|0) return 0 ;; esac
    ps -o etimes= -p "$_ft_pid" 2>/dev/null | tr -d ' ' || true
}

# fetch_unit_timeout_apply — write the drop-in when absent or different, then
# daemon-reload. Never fails the apply.
fetch_unit_timeout_apply() {
    [ -d "${FT_SYSTEMD_DIR:-/run/systemd/system}" ] || return 0
    [ -f "$FETCH_UNIT_DIR/$FETCH_UNIT_NAME" ] || return 0
    _ft_tmp="$(mktemp)"
    ft_render > "$_ft_tmp"
    if ft_same "$FETCH_DROPIN" "$_ft_tmp"; then
        rm -f -- "$_ft_tmp"
        return 0
    fi
    _ft_age="$(ft_run_age)"
    case "$_ft_age" in
        ''|*[!0-9]*)
            rm -f -- "$_ft_tmp"
            echo "noo-apply: noo-fetch unit: start timeout not set yet (this run's age cannot be read, and a reload would time it); the next run sets it"
            return 0 ;;
    esac
    if [ "$_ft_age" -ge "$FETCH_RELOAD_MAX_AGE_S" ]; then
        rm -f -- "$_ft_tmp"
        echo "noo-apply: noo-fetch unit: start timeout not set yet (this run started ${_ft_age} s ago, and a reload would time it); the next run sets it"
        return 0
    fi
    # shellcheck disable=SC2086
    if ! install -d -m 755 $FT_OWNER_ARGS "$FETCH_DROPIN_DIR" \
        || ! install -m 644 $FT_OWNER_ARGS "$_ft_tmp" "$FETCH_DROPIN"; then
        rm -f -- "$_ft_tmp"
        echo "noo-apply: noo-fetch unit: could not write $FETCH_DROPIN; the start timeout is not set" >&2
        return 0
    fi
    rm -f -- "$_ft_tmp"
    systemctl daemon-reload 2>/dev/null || true
    echo "noo-apply: noo-fetch unit: start timeout set ($FETCH_TIMEOUT_S s)"
    logger -t noo-apply "noo-fetch unit: start timeout set ($FETCH_TIMEOUT_S s)" 2>/dev/null || true
}
# END fetch_unit_timeout

# BEGIN addons_unit_bounds
# noo-addons-after-boot.service's bounds (i1160 risk 7), for a controller whose
# onboard wrote that unit before them. `noo onboard` writes the unit (only on a
# controller, at /etc/systemd/system); a fresh one carries the same lines. As
# a oneshot WantedBy=multi-user.target with the service defaults, it held
# multi-user.target for its whole run, with no start timeout. The controller's
# self node runs this applier, so the applier renders a FIXED drop-in itself
# (no kind carries it, nothing in a bundle changes a byte of it):
#   /etc/systemd/system/noo-addons-after-boot.service.d/10-bounds.conf
# Its [Unit] lines set DefaultDependencies=no and restore a service's other
# defaults by hand; its [Service] line bounds the run. Drop-ins merge into the
# unit before systemd adds default dependencies, so the drop-in alone makes an
# old unit equal to the new one. Written whenever it is absent or different,
# whatever the unit already says (bytes, 0644, root:root), then daemon-reload.
# Never a start, stop or restart: the unit runs once per boot. Only where
# systemd runs and the unit is installed. AB_UNIT_DIR / AB_OWNER_ARGS /
# AB_STAT_OWNER / AB_SYSTEMD_DIR are seams for the unprivileged test
# (tests/test_apply_addons_unit_bounds.py).
AB_UNIT_NAME=noo-addons-after-boot.service
AB_UNIT_DIR="${AB_UNIT_DIR:-/etc/systemd/system}"
AB_DROPIN_DIR="$AB_UNIT_DIR/$AB_UNIT_NAME.d"
AB_DROPIN="$AB_DROPIN_DIR/10-bounds.conf"
AB_TIMEOUT_S=3600
AB_OWNER_ARGS="${AB_OWNER_ARGS--o root -g root}"   # empty in tests (not root)
AB_STAT_OWNER="${AB_STAT_OWNER-root:root}"

# ab_render — the drop-in, fixed.
ab_render() {
    printf '%s\n' "# Written by noo-apply: the boot does not wait for add-on starts, and a stalled start ends." \
        "[Unit]" "DefaultDependencies=no" "Requires=sysinit.target" "After=sysinit.target basic.target" \
        "Conflicts=shutdown.target" "Before=shutdown.target" "" \
        "[Service]" "TimeoutStartSec=$AB_TIMEOUT_S"
}

# addons_unit_bounds_apply — write the drop-in when absent or different, then
# daemon-reload. Never fails the apply.
addons_unit_bounds_apply() {
    [ -d "${AB_SYSTEMD_DIR:-/run/systemd/system}" ] || return 0
    [ -f "$AB_UNIT_DIR/$AB_UNIT_NAME" ] || return 0
    _ab_tmp="$(mktemp)"
    ab_render > "$_ab_tmp"
    if [ -n "$AB_STAT_OWNER" ]; then
        if config_unchanged "$_ab_tmp" "$AB_DROPIN" 644 "$AB_STAT_OWNER"; then
            rm -f -- "$_ab_tmp"
            return 0
        fi
    elif [ -f "$AB_DROPIN" ] && cmp -s "$_ab_tmp" "$AB_DROPIN"; then
        rm -f -- "$_ab_tmp"
        return 0
    fi
    # shellcheck disable=SC2086
    if ! install -d -m 755 $AB_OWNER_ARGS "$AB_DROPIN_DIR" \
        || ! install -m 644 $AB_OWNER_ARGS "$_ab_tmp" "$AB_DROPIN"; then
        rm -f -- "$_ab_tmp"
        echo "noo-apply: noo-addons-after-boot unit: could not write $AB_DROPIN; its bounds are not set" >&2
        return 0
    fi
    rm -f -- "$_ab_tmp"
    systemctl daemon-reload 2>/dev/null || true
    echo "noo-apply: noo-addons-after-boot unit: bounds set (start timeout $AB_TIMEOUT_S s; multi-user.target does not wait)"
    logger -t noo-apply "noo-addons-after-boot unit: bounds set (start timeout $AB_TIMEOUT_S s)" 2>/dev/null || true
}
# END addons_unit_bounds

# ── teardown — the graceful, controller-initiated node destroy ─────────────
# A signed `teardown` kind means "return this node to never-met-the-fleet".
# It runs the local de-enroll — but that script deletes noo-apply itself,
# so it CANNOT run inline: it is launched DETACHED after a short delay, so
# this applier (and noo-fetch, which invoked it) report their result to the
# controller FIRST, then the node dismantles itself.
# The payload file's content is the node name, which must match — a signed
# teardown for node A cannot be replayed to destroy node B.
if [ -f "$WORK/files/teardown" ]; then
    # Line 1 = node name (must match). Line 2 (optional) = "purge-data".
    want="$(sed -n 1p "$WORK/files/teardown" | tr -d '[:space:]')"
    directive="$(sed -n 2p "$WORK/files/teardown" | tr -d '[:space:]')"
    have="$NODE_ID"
    DEENROLL_ARGS="--from-gate"
    case "$directive" in
        *purge-data*|*factory*)      DEENROLL_ARGS="$DEENROLL_ARGS --purge-data" ;;
    esac
    case "$directive" in
        *purge-tailscale*|*factory*) DEENROLL_ARGS="$DEENROLL_ARGS --purge-tailscale" ;;
    esac
    if [ -n "$want" ] && [ "$want" != "$have" ]; then
        echo "noo-apply: teardown names '$want' but this node is '$have' — refusing" >&2
        NOO_REFUSAL=payload_for_other_node; exit 76
    fi
    DEENROLL=/usr/local/bin/noo-deenroll
    if [ ! -x "$DEENROLL" ]; then
        echo "noo-apply: teardown requested but $DEENROLL is not installed" >&2
        NOO_REFUSAL=tool_missing; exit 69
    fi
    netns_unit_remove
    agent_protect_remove
    harness_egress_remove
    logger -t noo-apply "teardown authorized (node=$have) — dismantling in 5s, detached" 2>/dev/null || true
    echo "applied: teardown ($have) — node will dismantle itself in ~5s"
    # Finding #83: on the PULL lane this script runs inside noo-fetch.service
    # (Type=oneshot). setsid escapes the SESSION but not the CGROUP — the
    # moment the oneshot's main process exits, systemd reaps every process
    # left in the unit's cgroup, and the 5s grace guaranteed the dismantle
    # was still there to be killed. Every pull-rail teardown died this way,
    # silently, while the fetch signal made the controller print "collected".
    # A systemd-run transient unit runs in its OWN cgroup and survives; the
    # setsid fallback remains for non-systemd hosts (it always worked on
    # the retired gate/SSH lane, where no oneshot cgroup was involved).
    if command -v systemd-run >/dev/null 2>&1; then
        systemd-run --unit="noo-teardown-$$" --collect --quiet \
            sh -c "sleep 5; $DEENROLL $DEENROLL_ARGS >/var/log/noo-deenroll.log 2>&1" \
            && { logger -t noo-apply "teardown handed to transient unit noo-teardown-$$" 2>/dev/null || true; exit 0; }
        echo "noo-apply: systemd-run failed — falling back to setsid (may not survive a oneshot parent)" >&2
    fi
    setsid sh -c "sleep 5; $DEENROLL $DEENROLL_ARGS >/var/log/noo-deenroll.log 2>&1" </dev/null >/dev/null 2>&1 &
    exit 0
fi

# ── 3. Apply ───────────────────────────────────────────────────────────────
# Kinds are applied in DEPENDENCY order — env before unit before start — and
# the orchestration flags (restart? daemon-reload? first install?) are
# collected as we go, executed once at the end.
install -d -m 750 -o root -g noo-agent "$PKI/nodes/$NODE_ID"

applied="$HARNESS_REFUSED"
binary_shas=""
need_restart=0
need_daemon_reload=0
need_harness_restart=0
fresh_unit=0

# certs — root:noo-agent, group-readable
# ca.crt is a PUBLIC certificate: 644 so an unprivileged `noo upgrade` can
# pin the controller mirror to it (2026-09-03); the keys stay 640.
if [ -f "$WORK/files/ca.crt" ]; then
    if config_unchanged "$WORK/files/ca.crt" "$PKI/ca.crt" 644 root:noo-agent; then
        applied="$applied ca.crt=unchanged"
    else
        # need_harness_restart: the harness reads the CA as a systemd
        # credential (LoadCredential= in noo-harness.service, finding 116),
        # which systemd copies at START; a new CA reaches it only on a restart.
        install -m 644 -o root -g noo-agent "$WORK/files/ca.crt"   "$PKI/ca.crt"; chmod 755 /etc/noo "$PKI" 2>/dev/null || true; applied="$applied ca.crt"; need_restart=1; need_harness_restart=1
    fi
fi
# signing-pub — the fleet code-signing PUBLIC key (§3f R26). A public key:
# 644, same as ca.crt. Installing it is what moves this node off the
# CA-signed compatibility lane, so it is applied on the same pass that
# verified it, and no agent restart is needed — only noo-apply reads it.
[ -f "$WORK/files/signing-pub" ] && { install -m 644 -o root -g noo-agent "$WORK/files/signing-pub" "$PKI/signing.pub"; applied="$applied signing-pub"; }
# node.crt / node.key: an identical file (bytes, 640, root:noo-agent) is left
# alone and does not bounce the agent.
for _nk in node.crt node.key; do
    [ -f "$WORK/files/$_nk" ] || continue
    if config_unchanged "$WORK/files/$_nk" "$PKI/nodes/$NODE_ID/$_nk" 640 root:noo-agent; then
        applied="$applied $_nk=unchanged"
    else
        install -m 640 -o root -g noo-agent "$WORK/files/$_nk" "$PKI/nodes/$NODE_ID/$_nk"; applied="$applied $_nk"; need_restart=1
    fi
done

# svc-<x>.crt / svc-<x>.key — this node's backend door leaves (an earlier change
# A). Every backend the agent starts serves through a door that requires a
# client certificate (vLLM's own listener, a noo-stunnel-<x> sidecar for the
# rest), and the door serves with $PKI/services/<x>/service.{crt,key}; the
# agent refuses to start a backend whose leaf is missing or does not name
# its door. Read by root inside the door's container, so: root:root, key
# 0600, cert 0644 (the agent reads the cert's SANs as noo-agent), dir 0755.
#
# Each pair is checked before it replaces anything: both halves present,
# the cert chains to the CA this node trusts (installed above, so a CA
# transition bundle is judged against its own anchor), and the key is the
# cert's key. Installed next to the target and renamed over it, so a reader
# sees the old file or the new one, never half of one.
#
# A leaf the bundle does not carry is left alone. Dropping a node's leaf is
# revocation, which is its own act on the controller, not a side effect of
# a restage that happens to carry fewer kinds. No agent restart: the
# reconciler re-checks the door every tick and starts the backend once its
# leaf is here; a RUNNING door keeps the leaf it started with until its
# backend is next recreated.
# The TEI engine was removed in 0.6.30. An older controller's bundle may still
# carry svc-tei.*: it is accepted and installs nothing. A 0.6.29 install left
# its own leaf behind, so this applier removes exactly that leaf, on every
# apply, bundle or no bundle. Targets are the four paths below and nothing
# else: no glob, no `rm -r`. A symlinked directory, a symlinked or
# non-regular file, and any other file in the directory are left alone and
# reported; the directory is `rmdir`-ed only once it is empty.
# BEGIN retired_tei_leaf
if [ -f "$WORK/files/svc-tei.crt" ] || [ -f "$WORK/files/svc-tei.key" ]; then
    echo "noo-apply: svc-tei (the TEI engine was removed in 0.6.30) is accepted from an older controller's bundle and not installed"
fi
for _rt in tei tei-gpu; do
    _rd="$PKI/services/$_rt"
    [ -e "$_rd" ] || [ -L "$_rd" ] || continue
    if [ -L "$_rd" ]; then
        echo "noo-apply: $_rd is a symlink — left alone (retired TEI leaf not removed)" >&2
        continue
    fi
    for _rf in service.key service.crt; do
        _rp="$_rd/$_rf"
        [ -e "$_rp" ] || [ -L "$_rp" ] || continue
        if [ -f "$_rp" ] && [ ! -L "$_rp" ]; then
            if rm -f "$_rp"; then
                echo "noo-apply: removed retired TEI leaf $_rp"
                applied="$applied retired-tei-leaf-removed=services/$_rt/$_rf"
            else
                echo "noo-apply: could not remove retired TEI leaf $_rp" >&2
            fi
        else
            echo "noo-apply: $_rp is a symlink or not a regular file — left alone" >&2
        fi
    done
    if [ -d "$_rd" ]; then
        if rmdir "$_rd" 2>/dev/null; then
            echo "noo-apply: removed empty retired TEI directory $_rd"
        else
            echo "noo-apply: $_rd still holds other files — left alone" >&2
        fi
    fi
done
# END retired_tei_leaf
for _svc in vllm llamacpp ollama reranker; do
    _c="$WORK/files/svc-$_svc.crt"; _k="$WORK/files/svc-$_svc.key"
    [ -f "$_c" ] || [ -f "$_k" ] || continue
    [ -f "$_c" ] && [ -f "$_k" ] || { echo "noo-apply: svc-$_svc carries half a leaf (cert and key travel together) — refusing" >&2; NOO_REFUSAL=service_leaf_invalid; exit 65; }
    # Identical to what is installed (bytes, key 600 / cert 644, root:root):
    # nothing to install, so no .next file is written and no rename happens.
    # The CA/key verification below is for what we are ABOUT TO INSTALL; an
    # unchanged file was verified when it was installed and is already
    # trusted, so it is not re-judged here. Any difference (or a missing or
    # unreadable file) falls through to verify + install as before.
    _d="$PKI/services/$_svc"
    if config_unchanged "$_k" "$_d/service.key" 600 root:root \
        && config_unchanged "$_c" "$_d/service.crt" 644 root:root; then
        applied="$applied svc-$_svc=unchanged"
        continue
    fi
    openssl verify -CAfile "$PKI/ca.crt" "$_c" >/dev/null 2>&1 \
        || { echo "noo-apply: svc-$_svc.crt does not verify against $PKI/ca.crt — refusing" >&2; NOO_REFUSAL=service_leaf_untrusted; exit 65; }
    # Compared as text, and each side must be non-empty: two failed
    # openssl calls would otherwise agree with each other.
    _cp="$(openssl x509 -in "$_c" -noout -pubkey 2>/dev/null || true)"
    _kp="$(openssl pkey -in "$_k" -pubout 2>/dev/null || true)"
    [ -n "$_cp" ] && [ -n "$_kp" ] && [ "$_cp" = "$_kp" ] \
        || { echo "noo-apply: svc-$_svc.key is not the key of svc-$_svc.crt — refusing" >&2; NOO_REFUSAL=service_leaf_invalid; exit 65; }
    _d="$PKI/services/$_svc"
    install -d -m 755 -o root -g root "$PKI/services" "$_d"
    install -m 600 -o root -g root "$_k" "$_d/.service.key.next"
    install -m 644 -o root -g root "$_c" "$_d/.service.crt.next"
    mv -f "$_d/.service.key.next" "$_d/service.key"
    mv -f "$_d/.service.crt.next" "$_d/service.crt"
    applied="$applied svc-$_svc"
done

# svc-addon-<addon>-<workload>.crt|.key — an enabled add-on's node workload
# door leaf. Same checks, ownership, modes and temp + rename as the static
# loop above (kept as a copy of it, not a function: the static install block
# is lifted verbatim by tests/test_apply_unchanged_configs.py), into
# $PKI/services/addon-<addon>-<workload>/. Never deletes one the bundle omits.
for _asvc in $(for _af in "$WORK"/files/svc-addon-*.crt "$WORK"/files/svc-addon-*.key; do
        [ -e "$_af" ] || continue
        _ab="$(basename "$_af")"; _ab="${_ab#svc-}"; echo "${_ab%.*}"
    done | sort -u); do
    addon_leaf_kind_ok "svc-$_asvc.crt" || { echo "noo-apply: svc-$_asvc is not a well-formed add-on leaf name — refusing" >&2; NOO_REFUSAL=service_leaf_invalid; exit 65; }
    _c="$WORK/files/svc-$_asvc.crt"; _k="$WORK/files/svc-$_asvc.key"
    [ -f "$_c" ] && [ -f "$_k" ] || { echo "noo-apply: svc-$_asvc carries half a leaf (cert and key travel together) — refusing" >&2; NOO_REFUSAL=service_leaf_invalid; exit 65; }
    _d="$PKI/services/$_asvc"
    if config_unchanged "$_k" "$_d/service.key" 600 root:root \
        && config_unchanged "$_c" "$_d/service.crt" 644 root:root; then
        applied="$applied svc-$_asvc=unchanged"
        continue
    fi
    openssl verify -CAfile "$PKI/ca.crt" "$_c" >/dev/null 2>&1 \
        || { echo "noo-apply: svc-$_asvc.crt does not verify against $PKI/ca.crt — refusing" >&2; NOO_REFUSAL=service_leaf_untrusted; exit 65; }
    _cp="$(openssl x509 -in "$_c" -noout -pubkey 2>/dev/null || true)"
    _kp="$(openssl pkey -in "$_k" -pubout 2>/dev/null || true)"
    [ -n "$_cp" ] && [ -n "$_kp" ] && [ "$_cp" = "$_kp" ] \
        || { echo "noo-apply: svc-$_asvc.key is not the key of svc-$_asvc.crt — refusing" >&2; NOO_REFUSAL=service_leaf_invalid; exit 65; }
    install -d -m 755 -o root -g root "$PKI/services" "$_d"
    install -m 600 -o root -g root "$_k" "$_d/.service.key.next"
    install -m 644 -o root -g root "$_c" "$_d/.service.crt.next"
    mv -f "$_d/.service.key.next" "$_d/service.key"
    mv -f "$_d/.service.crt.next" "$_d/service.crt"
    applied="$applied svc-$_asvc"
done

# agent-env — credentials; root-only, systemd (pid 1) reads it, not the agent
# ── grant_traverse USER PATH ──────────────────────────────────────────────
# Every EXISTING ancestor of PATH must be traversable by USER, or the agent
# sees PATH as absent: on host8 the data root sat under /media/<user>/, a
# udisks mount parent that is 750 root:root plus an ACL for that one person,
# and the agent's system user spent five days (2026-09-13 → 09-18) logging
# `mkdir /media/<user>/<drive>: permission denied` against a drive that was
# mounted the whole time. An execute-only ACL is the smallest grant that
# lets a user pass through a directory without listing it, and it is
# granted only where traverse is actually missing.
# BEGIN grant_traverse
# setfacl's presence is checked ONCE, not per path: when it is missing the
# fix this printed per line (`setfacl -m ...`) needs the very binary that
# is missing, so a worker without the `acl` package (Ubuntu 24.04 minimal
# has no ACL tools installed by default) got the same unusable paragraph
# repeated once per ancestor directory across every declared root — seven
# WARNING lines on the 2026-09-29 newcomer upgrade rehearsal. Missing-binary
# paths are queued (newline-separated string — this block is exercised
# under plain /bin/sh, no arrays) in _GT_MISSING_PATHS and reported
# together, once, by grant_traverse_flush_missing (called after all
# grant_traverse calls). The "refused" case (setfacl present but the call
# itself failed — wrong filesystem, permissions, etc.) is a per-path
# problem and keeps its per-path message.
_GT_SETFACL_PRESENT=1
command -v setfacl >/dev/null 2>&1 || _GT_SETFACL_PRESENT=0
_GT_MISSING_PATHS=""

grant_traverse() {
    _gt_user="$1"; _gt_d="$2"; _gt_list=""
    while [ -n "$_gt_d" ] && [ "$_gt_d" != "/" ] && [ "$_gt_d" != "." ]; do
        _gt_list="$_gt_d
$_gt_list"
        _gt_d="$(dirname "$_gt_d")"
    done
    # Top-down, shallowest first: `test -x` on a directory fails for every
    # directory BELOW a closed one too, so a bottom-up walk granted the whole
    # chain (host8, 2026-09-18: three grants for one closed /media/<user>).
    # Granting the shallowest refusal first makes the deeper checks pass on
    # their own merits, so only the directories that actually refuse are
    # touched. Newline-separated: a path may contain a space.
    while IFS= read -r _gt_d; do
        [ -n "$_gt_d" ] || continue
        if [ -d "$_gt_d" ] && ! runuser -u "$_gt_user" -- test -x "$_gt_d" 2>/dev/null; then
            if [ "$_GT_SETFACL_PRESENT" = 1 ] && setfacl -m "u:$_gt_user:--x" "$_gt_d" 2>/dev/null; then
                echo "noo-apply: granted $_gt_user traverse (execute-only) on $_gt_d — a declared root lives below it"
            elif [ "$_GT_SETFACL_PRESENT" = 0 ]; then
                if ! printf '%s\n' "$_GT_MISSING_PATHS" | grep -qxF "$_gt_d"; then
                    _GT_MISSING_PATHS="${_GT_MISSING_PATHS:+$_GT_MISSING_PATHS
}$_gt_d"
                fi
            else
                echo "noo-apply: WARNING: $_gt_d is not traversable by $_gt_user and could not be granted (setfacl refused) — the agent cannot reach $2; fix on this host: setfacl -m u:$_gt_user:--x $_gt_d" >&2
            fi
        fi
    done <<GT_EOF
$_gt_list
GT_EOF
}

# Reports every path queued by a missing `setfacl` binary in ONE paragraph
# instead of once per path. No-op if nothing was queued (setfacl present,
# or nothing needed a grant). Call once, after all grant_traverse calls.
grant_traverse_flush_missing() {
    [ -z "$_GT_MISSING_PATHS" ] && return 0
    echo "noo-apply: WARNING: the acl package is not installed — \`sudo apt-get install -y acl\` then re-run \`noo cluster provision <node>\` from the controller, or restage with \`noo upgrade --nodes\`" >&2
    echo "noo-apply: WARNING: until then noo-agent cannot reach:" >&2
    printf '%s\n' "$_GT_MISSING_PATHS" | while IFS= read -r _gt_p; do
        [ -n "$_gt_p" ] || continue
        echo "noo-apply: WARNING:   $_gt_p" >&2
    done
}
# END grant_traverse

# ── hf_hub_reown NOO_DATA_ROOT HF_CACHE_DIR ───────────────────────────────
# HF_CACHE_DIR/hub is where HF weights land (node-agent-go MirrorHFRepo
# preseeds into HF_CACHE_DIR/hub). On a fresh controller the onboard storage
# step made hub BEFORE prep-host created noo-agent, so it stayed 0:0 while
# prep-host re-owned hf-cache to noo-agent: the agent could not write the
# weights (ctrl since 2026-09-07, a root-owned hub WITH content whose
# snapshots/ are relative symlinks into ../../blobs). This root applier
# repairs exactly that, and nothing else:
#   a. the target is "$HF_CACHE_DIR/hub", HF_CACHE_DIR from the staged
#      agent-env;
#   b. HF_CACHE_DIR resolves (realpath -e) strictly INSIDE NOO_DATA_ROOT and
#      no component of it below the root is a symlink, else refused;
#   c. hub itself a symlink, or not a directory: refused;
#   d. acts only when hub's owner uid is 0 AND hf-cache's owner is noo-agent;
#      hub takes hf-cache's uid:gid;
#   e. `chown -R -P -h`: owner only (never a chmod), physical walk, a symlink
#      is re-owned itself and never followed out of the tree;
#   f. one line: "re-owned <hub> (<n> entries) to noo-agent", or the refusal.
# HF_HUB_CHOWN / HF_HUB_ROOT_UID / HF_HUB_AGENT_USER are fixed here; the
# block's test (tests/test_apply_hf_hub_reown.py) sources it and overrides
# them to run unprivileged (a chown shim that logs what it would re-own).
# BEGIN hf_hub_reown
HF_HUB_CHOWN=chown
HF_HUB_ROOT_UID=0
HF_HUB_AGENT_USER=noo-agent
hf_hub_refuse() {
    echo "noo-apply: WARNING: hf-cache/hub not re-owned: $1" >&2
}
hf_hub_reown() {
    _hh_root="${1%/}"; _hh_cache="${2%/}"
    [ -n "$_hh_root" ] && [ -n "$_hh_cache" ] || return 0
    _hh_hub="$_hh_cache/hub"
    { [ -e "$_hh_hub" ] || [ -L "$_hh_hub" ]; } || return 0
    _hh_auid="$(id -u "$HF_HUB_AGENT_USER" 2>/dev/null)" || return 0
    [ -n "$_hh_auid" ] || return 0
    # b: physically inside the data root.
    _hh_rr="$(realpath -e -- "$_hh_root" 2>/dev/null)" \
        || { hf_hub_refuse "NOO_DATA_ROOT $_hh_root does not resolve"; return 0; }
    _hh_rc="$(realpath -e -- "$_hh_cache" 2>/dev/null)" \
        || { hf_hub_refuse "HF_CACHE_DIR $_hh_cache does not resolve"; return 0; }
    case "$_hh_rc" in
        "$_hh_rr"/?*) ;;
        *) hf_hub_refuse "HF_CACHE_DIR $_hh_cache resolves to $_hh_rc, not inside NOO_DATA_ROOT $_hh_rr"; return 0 ;;
    esac
    _hh_d="$_hh_cache"
    while [ "$_hh_d" != "$_hh_root" ]; do
        if [ -L "$_hh_d" ]; then
            hf_hub_refuse "$_hh_d is a symlink (HF_CACHE_DIR $_hh_cache must not pass through one below NOO_DATA_ROOT)"; return 0
        fi
        _hh_up="$(dirname -- "$_hh_d")"
        if [ "$_hh_up" = "$_hh_d" ]; then
            hf_hub_refuse "HF_CACHE_DIR $_hh_cache is not under NOO_DATA_ROOT $_hh_root"; return 0
        fi
        _hh_d="$_hh_up"
    done
    # c: hub is a real directory.
    if [ -L "$_hh_hub" ]; then hf_hub_refuse "$_hh_hub is a symlink"; return 0; fi
    if [ ! -d "$_hh_hub" ]; then hf_hub_refuse "$_hh_hub is not a directory"; return 0; fi
    # d: only the 0-owned hub under the agent's hf-cache.
    _hh_huid="$(stat -c %u -- "$_hh_hub")" || return 0
    _hh_cown="$(stat -c %u:%g -- "$_hh_cache")" || return 0
    [ "$_hh_huid" = "$HF_HUB_ROOT_UID" ] || return 0
    [ "${_hh_cown%%:*}" = "$_hh_auid" ] || return 0
    # e: owner only, physical, never through a symlink.
    _hh_n="$(find -P "$_hh_hub" -mindepth 1 2>/dev/null | wc -l | tr -d ' ')"
    if "$HF_HUB_CHOWN" -R -P -h "$_hh_cown" -- "$_hh_hub"; then
        echo "noo-apply: re-owned $_hh_hub ($_hh_n entries) to $HF_HUB_AGENT_USER"
    else
        hf_hub_refuse "chown -R -P -h $_hh_cown $_hh_hub failed"
    fi
}
# END hf_hub_reown

# BEGIN host_telemetry
# host-telemetry — switch off tailscaled's client-log upload on this node
# (docs/security/telemetry.md, "Host software"). Delivered ONLY by an
# operator's `noo cluster host-telemetry apply`: it restarts tailscaled, which
# drops the node's tailnet link for a few seconds, so nothing sends it
# unattended. Idempotent:
#   * /etc/noo/allow-tailscale-log-upload exists -> the operator opted in
#     (Tailscale support needs the logs); touch nothing.
#   * ensure TS_NO_LOGS_NO_SUPPORT=true in /etc/default/tailscaled;
#   * restart tailscaled ONLY if the file changed or the RUNNING process
#     lacks the switch (a file edited without a restart changes nothing);
#     a tailscaled that is not running is left stopped.
# The path/stub variables exist so tests/test_host_telemetry_applier.py can
# run this block against a temp tree.
HT_MARKER="${HT_MARKER:-/etc/noo/allow-tailscale-log-upload}"
HT_DEFAULTS="${HT_DEFAULTS:-/etc/default/tailscaled}"
HT_PROC="${HT_PROC:-/proc}"
HT_SYSTEMD="${HT_SYSTEMD:-/run/systemd/system}"
# yes | no | none (not running): does the running tailscaled carry the switch?
_ht_running_state() {
    _ht_pid="$(pidof tailscaled 2>/dev/null | awk '{print $1}')"
    [ -n "$_ht_pid" ] || { echo none; return 0; }
    if { tr '\0' '\n' < "$HT_PROC/$_ht_pid/cmdline" 2>/dev/null; tr '\0' '\n' < "$HT_PROC/$_ht_pid/environ" 2>/dev/null; } \
        | grep -qE '^(-{1,2}no-logs-no-support(=(true|1))?|TS_NO_LOGS_NO_SUPPORT=(true|1))$'; then
        echo yes
    else
        echo no
    fi
}
host_telemetry_apply() {
    if [ -e "$HT_MARKER" ]; then
        echo "host-telemetry: skipped - operator opt-in ($HT_MARKER exists); tailscaled left as it is"
        return 0
    fi
    if [ ! -d "$HT_SYSTEMD" ]; then
        echo "host-telemetry: skipped - no systemd on this node"
        return 0
    fi
    if ! command -v tailscaled >/dev/null 2>&1 && [ ! -e "$HT_DEFAULTS" ]; then
        echo "host-telemetry: skipped - tailscaled is not installed here"
        return 0
    fi
    _ht_changed=0
    if ! grep -qsE '^[^#]*(no-logs-no-support|TS_NO_LOGS_NO_SUPPORT=(true|1))' "$HT_DEFAULTS"; then
        mkdir -p "$(dirname "$HT_DEFAULTS")"
        # Never glue the new line onto an unterminated last line.
        if [ -s "$HT_DEFAULTS" ] && [ -n "$(tail -c1 "$HT_DEFAULTS")" ]; then echo >> "$HT_DEFAULTS"; fi
        echo 'TS_NO_LOGS_NO_SUPPORT=true' >> "$HT_DEFAULTS"
        _ht_changed=1
    fi
    _ht_state="$(_ht_running_state)"
    if [ "$_ht_state" = none ]; then
        _ht_msg="host-telemetry: tailscaled is not running; the switch is in $HT_DEFAULTS for its next start"
        [ "$_ht_changed" = 1 ] || _ht_msg="host-telemetry: already off (not running; $HT_DEFAULTS has the switch)"
        echo "$_ht_msg"
        return 0
    fi
    if [ "$_ht_changed" = 0 ] && [ "$_ht_state" = yes ]; then
        echo "host-telemetry: already off (no change, tailscaled not restarted)"
        return 0
    fi
    systemctl restart tailscaled || { echo "host-telemetry: systemctl restart tailscaled failed" >&2; return 1; }
    for _ht_i in 1 2 3 4 5 6 7 8 9 10; do
        systemctl is-active --quiet tailscaled && break
        sleep 2
    done
    systemctl is-active --quiet tailscaled || { echo "host-telemetry: tailscaled did not come back after the restart" >&2; return 1; }
    logger -t noo-apply "host-telemetry: tailscaled restarted with log upload off" 2>/dev/null || true
    echo "host-telemetry: tailscaled client log upload off (restarted)"
}
# Exactly one non-blank line, `NODE=<name>`, naming this node. Returns 65 for
# any other content (extra lines, a command, a path, a value), 76 for another
# node's name.
host_telemetry_payload_ok() {  # $1 = payload file, $2 = this node's id
    if [ "$(grep -c '[^[:space:]]' "$1")" != 1 ] || ! grep -qE '^NODE=[A-Za-z0-9._-]+$' "$1"; then
        echo "noo-apply: host-telemetry carries nothing but NODE=<name> - refusing a payload with anything else" >&2
        NOO_REFUSAL=node_payload_invalid; return 65
    fi
    _ht_want="$(sed -n 's/^NODE=//p' "$1")"
    if [ "$_ht_want" != "$2" ]; then
        echo "noo-apply: host-telemetry names '$_ht_want' but this node is '$2' - refusing" >&2
        NOO_REFUSAL=payload_for_other_node; return 76
    fi
}
# END host_telemetry

# ── agent secrets as FILES ─────────────────────────────
# The controller renders the agent env with plain values (and nats-creds /
# fleet-secrets merge plain lines into it). The agent itself reads each of
# AGENT_SECRET_KEYS as NAME_FILE > NOO_SECRET_NAME > NAME (node-agent-go
# internal/config/secretenv.go), so once the installed binary can, this
# applier moves every plain value into its own file — 0600, owned by the
# agent's user, under AGENT_SECRET_DIR — and leaves only a NAME_FILE pointer
# in the env. The values then live in one file each and nowhere else on
# disk; the process environment carries paths.
#
# The APPLIER decides, not the controller, and it decides from the binary
# that is installed when the bundle is done (grep for the capability marker
# the agent logs at startup — the agent is never executed to ask). That is
# what makes both roll orders safe with no pre-roll step:
#   * old agent, new applier: no marker → the env stays (or goes back to)
#     plain values, so an older binary never boots pointed at a file it
#     cannot read. A rollback that reinstalls an old agent through a bundle
#     inlines the files back here and removes them.
#   * new agent, old env: the reader falls through to the plain NAME; the
#     first bundle this applier sees converts it — every bundle, whether or
#     not it carries agent-env, so `noo upgrade --nodes` converts a node that
#     is never re-provisioned.
# The same block runs in provision --local's install script (provision.rs
# extracts it between the markers), so the controller's own node converts
# too. tests/test_agent_secret_files_applier.py drives it.
# BEGIN agent_secret_files
AGENT_SECRET_KEYS="NOO_NODE_AGENT_TOKEN NOO_CLUSTER_SECRET NATS_NODE_PASSWORD"
# Retired secrets an old env or backup may still hold in plain text: never
# moved into files (nothing reads them), only stripped from the backup.
# NATS_PASSWORD is the shared bus password an earlier change retired.
AGENT_RETIRED_SECRET_KEYS="NATS_PASSWORD"
AGENT_SECRET_CAPABILITY="noo-agent-reads-secret-files/1"
# The harness (the gateway binary's `harness` subcommand) reads
# its env the same way since an earlier change — gateway-rust/src/harness_main.rs
# HARNESS_SECRET_KEYS / HARNESS_SECRET_FILES_CAPABILITY. Its own list and
# marker: the harness binary is a different binary on its own roll.
HARNESS_SECRET_KEYS="NOO_NODE_AGENT_TOKEN NOO_CLUSTER_SECRET NATS_NODE_PASSWORD"
HARNESS_SECRET_CAPABILITY="noo-harness-reads-secret-files/1"

# _asf_value FILE KEY — the last `KEY=` assignment's value as systemd reads
# it: CR dropped, one pair of surrounding quotes removed.
_asf_value() {
    sed -n "s/^$2=//p" "$1" 2>/dev/null | tail -1 | tr -d '\015' \
        | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\\(.*\\)'\$/\\1/"
}

# agent_env_secret FILE KEY — KEY's value from an agent env, following a
# KEY_FILE pointer when there is one (the reader's order, for this root
# script's own consumers: the harness pair, the fetch report bearer).
agent_env_secret() {
    _aes_p="$(_asf_value "$1" "${2}_FILE")"
    if [ -n "$_aes_p" ]; then
        cat "$_aes_p" 2>/dev/null
        return 0
    fi
    _asf_value "$1" "$2"
}

# agent_secret_files ENV DIR AGENT_BIN OWNER [BACKUP] [KEYS] [MARKER]
# Converges ENV to pointers (AGENT_BIN carries MARKER) or to plain values
# (it does not). Sets ASF_CHANGED=1 when ENV was rewritten. KEYS / MARKER
# default to the agent's; the harness passes its own.
agent_secret_files() {
    _env="$1"; _dir="$2"; _bin="$3"; _own="$4"; _bak="${5:-}"
    _keys_list="${6:-$AGENT_SECRET_KEYS}"; _marker="${7:-$AGENT_SECRET_CAPABILITY}"
    ASF_CHANGED=0
    [ -f "$_env" ] || return 0
    if [ -f "$_bin" ] && grep -qaF "$_marker" "$_bin"; then
        _mode=files
    else
        _mode=env
    fi
    _grp="$(id -gn "$_own" 2>/dev/null || echo "$_own")"
    _tmp="$(mktemp)"
    chmod 600 "$_tmp"
    cp "$_env" "$_tmp"
    _moved=""
    for _k in $_keys_list; do
        _f="$_dir/$_k"
        _plain="$(_asf_value "$_tmp" "$_k")"
        _ptr="$(_asf_value "$_tmp" "${_k}_FILE")"
        if [ "$_mode" = files ]; then
            if [ -n "$_plain" ]; then
                # A plain value is the newest word (an agent-env or a merge
                # in THIS bundle wrote it): it replaces the file.
                # Every step checked by hand: this runs as `... || exit`,
                # where the shell's errexit does not reach inside.
                # The DIRECTORY is this (root) process's, group-readable by
                # the agent's group: the agent may read its files but never
                # create an entry here, so it cannot plant a link for root
                # to write through.
                if ! { install -d -m 750 -o "$(id -un)" -g "$_grp" "$_dir" \
                        && rm -f "$_f.next" \
                        && ( umask 077; printf '%s' "$_plain" > "$_f.next" ) \
                        && chown "$_own:$_grp" "$_f.next" \
                        && chmod 600 "$_f.next" \
                        && mv -f "$_f.next" "$_f"; }; then
                    echo "noo-apply: could not write $_f for $_own — leaving $_env as it was" >&2
                    rm -f "$_f.next" "$_tmp" "$_tmp.x"
                    NOO_REFUSAL=node_write_failed; return 73
                fi
                grep -vE "^(${_k}|${_k}_FILE)=" "$_tmp" > "$_tmp.x" || true
                printf '%s_FILE=%s\n' "$_k" "$_f" >> "$_tmp.x"
                mv -f "$_tmp.x" "$_tmp"
                _moved="$_moved $_k"
            elif [ -n "$_ptr" ]; then
                # Already a pointer. Drop an empty `KEY=` beside it so the
                # file never shows the reader a second, blank, opinion.
                grep -vE "^${_k}=\$" "$_tmp" > "$_tmp.x" || true
                mv -f "$_tmp.x" "$_tmp"
            else
                # Nothing configured: a file left from before is residue.
                rm -f "$_f"
            fi
        else
            if [ -n "$_ptr" ]; then
                _v="$_plain"
                if [ -z "$_v" ] && [ -r "$_ptr" ]; then
                    _v="$(cat "$_ptr")"
                fi
                [ -n "$_v" ] || echo "noo-apply: WARNING: $_k points at $_ptr, which is missing or empty — the installed agent will start without it; \`noo cluster provision <node>\` redelivers it" >&2
                case "$_v" in
                    *"
"*) echo "noo-apply: $_ptr holds more than one line — not inlining $_k into $_env" >&2; rm -f "$_tmp"; NOO_REFUSAL=secret_pointer_multiline; return 65 ;;
                esac
                grep -vE "^(${_k}|${_k}_FILE)=" "$_tmp" > "$_tmp.x" || true
                [ -n "$_v" ] && printf '%s=%s\n' "$_k" "$_v" >> "$_tmp.x"
                mv -f "$_tmp.x" "$_tmp"
                _moved="$_moved $_k"
            fi
        fi
    done
    if ! cmp -s "$_tmp" "$_env"; then
        grep -qE '^NODE_ID=.+' "$_tmp" || { echo "noo-apply: secret-file conversion lost NODE_ID — aborting" >&2; rm -f "$_tmp"; NOO_REFUSAL=merge_lost_node_id; return 70; }
        if ! { cp "$_tmp" "$_env.next" && chmod 600 "$_env.next" && mv -f "$_env.next" "$_env"; }; then
            echo "noo-apply: could not rewrite $_env" >&2
            rm -f "$_tmp" "$_env.next"
            NOO_REFUSAL=node_write_failed; return 73
        fi
        ASF_CHANGED=1
        if [ "$_mode" = files ]; then
            echo "noo-apply: secrets in $_env moved to files under $_dir:$_moved"
        else
            echo "noo-apply: $_bin cannot read secret files — values inlined back into $_env:$_moved"
        fi
    fi
    rm -f "$_tmp"
    # Inlined (or never used): the files go only once the env no longer
    # points at them.
    if [ "$_mode" = env ]; then
        for _k in $_keys_list; do rm -f "$_dir/$_k"; done
        rmdir "$_dir" 2>/dev/null || true
    fi
    # The container-era capture beside the env (kept for diffing) held the
    # same values in plain text. Once they live in files, strip them there:
    # a secret left lying about in a backup is exactly what this removes.
    if [ "$_mode" = files ] && [ -n "$_bak" ] && [ -f "$_bak" ]; then
        _keys="$(printf '%s %s' "$_keys_list" "$AGENT_RETIRED_SECRET_KEYS" | tr ' ' '|')"
        if grep -qE "^($_keys)=" "$_bak"; then
            grep -vE "^($_keys)=" "$_bak" > "$_bak.next" || true
            chmod 600 "$_bak.next"
            mv -f "$_bak.next" "$_bak"
            echo "noo-apply: removed the agent's secret values from $_bak"
        fi
    fi
    return 0
}
# END agent_secret_files

# BEGIN asf_unchanged
# asf_owner — the user that owns the agent's secret files: the unit's User=
# (the unit this bundle carries when it carries one, else the installed one),
# falling back to root on a host with no such user (provision --local).
asf_owner() {
    _ao="$(sed -n 's/^User=//p' "${WORK:-/nonexistent}/files/agent-unit" /etc/systemd/system/noo-node-agent.service 2>/dev/null | head -1)"
    { [ -n "$_ao" ] && id -u "$_ao" >/dev/null 2>&1; } || _ao=root
    printf '%s\n' "$_ao"
}

# asf_unchanged CANDIDATE ENV DIR BIN OWNER [KEYS] [MARKER] — would installing
# CANDIDATE as ENV and then running agent_secret_files leave exactly what is on
# disk now? Answered by running the REAL agent_secret_files on a copy of
# CANDIDATE against a scratch secrets directory (so the normalisation, the
# pointer shape, the quoting rules and the capability test cannot drift from
# what the applier does), pointing its `KEY_FILE=` lines back at the real DIR,
# then comparing: (a) the normalised env against ENV (bytes, 600 root:root) and
# (b) every secret value it would write against the file at DIR/KEY (bytes,
# 600, OWNER:its group). A pointer already aimed at DIR keeps whatever file is
# there. Any difference, a missing file, a scratch run that fails, or an owner
# that does not exist yet returns 1, and the caller installs exactly as it
# always did. Nothing under the real DIR or ENV is touched.
asf_unchanged() {
    _au_cand="$1"; _au_env="$2"; _au_dir="$3"; _au_bin="$4"; _au_own="$5"
    _au_keys="${6:-$AGENT_SECRET_KEYS}"; _au_marker="${7:-$AGENT_SECRET_CAPABILITY}"
    [ -f "$_au_env" ] || return 1
    id -u "$_au_own" >/dev/null 2>&1 || return 1
    _au_grp="$(id -gn "$_au_own" 2>/dev/null || echo "$_au_own")"
    _au_root="$(mktemp -d)" || return 1
    _au_rc=1
    if cp "$_au_cand" "$_au_root/env" && chmod 600 "$_au_root/env" \
        && agent_secret_files "$_au_root/env" "$_au_root/s" "$_au_bin" "$_au_own" "" "$_au_keys" "$_au_marker" >/dev/null 2>&1 \
        && sed "s|^\([A-Za-z0-9_]*_FILE\)=$_au_root/s/|\1=$_au_dir/|" "$_au_root/env" > "$_au_root/env.final" \
        && config_unchanged "$_au_root/env.final" "$_au_env" 600 root:root; then
        _au_rc=0
        for _au_k in $_au_keys; do
            if [ -f "$_au_root/s/$_au_k" ]; then
                config_unchanged "$_au_root/s/$_au_k" "$_au_dir/$_au_k" 600 "$_au_own:$_au_grp" || _au_rc=1
            elif grep -qE "^${_au_k}_FILE=$_au_dir/$_au_k\$" "$_au_root/env.final"; then
                [ -f "$_au_dir/$_au_k" ] || _au_rc=1
            else
                [ ! -e "$_au_dir/$_au_k" ] || _au_rc=1
            fi
        done
    fi
    rm -rf "$_au_root"
    return $_au_rc
}

# agent_env_same CANDIDATE INSTALLED / harness_env_same CANDIDATE INSTALLED —
# the question every env-writing kind asks: is this already what the node holds
# (as written, or as agent_secret_files leaves it)?
agent_env_same() {
    config_unchanged "$1" "$2" 600 root:root \
        || asf_unchanged "$1" "$2" /etc/noo/agent-secrets /usr/local/bin/noo-node-agent "$(asf_owner)"
}
harness_env_same() {
    config_unchanged "$1" "$2" 600 root:root \
        || asf_unchanged "$1" "$2" /etc/noo/harness-secrets /usr/local/bin/noo-gateway noo-harness \
            "$HARNESS_SECRET_KEYS" "$HARNESS_SECRET_CAPABILITY"
}
# END asf_unchanged

# agent-env replaces /etc/noo-node-agent.env WHOLE, and the node's NATS pair
# is not an agent-env key: it arrives only as `nats-creds`. A bundle that
# carries agent-env WITHOUT nats-creds therefore used to drop the pair the
# node already held, and the agent came back with no bus credential while
# still registering over HTTP (the controller's local lane did exactly that).
# So the pair the installed env holds is carried into the new one, but only
# when it is THIS node's (NATS_NODE_USER = node-<NODE_ID>): a renamed node
# never inherits another principal's credential. A bundle that carries
# nats-creds replaces the pair below, as before.
# tests/test_apply_nats_pair_carry.py drives this block.
# BEGIN agent_env_nats_carry
# agent_env_carry_nats_pair NEW_ENV OLD_ENV NODE_ID — append OLD_ENV's pair
# lines (user, password or its _FILE pointer) to NEW_ENV, a staged copy.
agent_env_carry_nats_pair() {
    _cn_new="$1"; _cn_old="$2"; _cn_id="$3"
    [ -f "$_cn_old" ] || return 0
    _cn_user="$(sed -n 's/^NATS_NODE_USER=//p' "$_cn_old" | tail -1 | tr -d '\015"'"'")"
    if [ -z "$_cn_user" ]; then
        echo "noo-apply: NOTICE: this bundle carries no nats-creds and $_cn_old holds no NATS pair — the agent starts without a bus credential; \`noo cluster nats-creds rotate $_cn_id\` delivers one" >&2
        return 0
    fi
    if [ "$_cn_user" != "node-$_cn_id" ]; then
        echo "noo-apply: NOTICE: the NATS pair in $_cn_old belongs to '$_cn_user', not node-$_cn_id — not carried; \`noo cluster nats-creds rotate $_cn_id\` delivers this node's own" >&2
        return 0
    fi
    grep -vE '^(NATS_NODE_USER|NATS_NODE_PASSWORD|NATS_NODE_PASSWORD_FILE)=' "$_cn_new" > "$_cn_new.x" || true
    for _cn_k in NATS_NODE_USER NATS_NODE_PASSWORD NATS_NODE_PASSWORD_FILE; do
        grep -E "^${_cn_k}=" "$_cn_old" | tail -1 >> "$_cn_new.x" || true
    done
    mv -f "$_cn_new.x" "$_cn_new"
    echo "noo-apply: NOTICE: this bundle carries no nats-creds — kept this node's existing NATS pair ($_cn_user) from $_cn_old"
    return 0
}
# END agent_env_nats_carry

if [ -f "$WORK/files/agent-env" ]; then
    grep -qE '^NODE_ID=.+' "$WORK/files/agent-env" \
        || { echo "noo-apply: agent-env lacks NODE_ID — refusing a config that boots an anonymous agent" >&2; NOO_REFUSAL=env_shape; exit 65; }
    STAGED_ENV="$(mktemp)"
    chmod 600 "$STAGED_ENV"
    cp "$WORK/files/agent-env" "$STAGED_ENV"
    if [ ! -f "$WORK/files/nats-creds" ]; then
        agent_env_carry_nats_pair "$STAGED_ENV" /etc/noo-node-agent.env \
            "$(grep -E '^NODE_ID=' "$WORK/files/agent-env" | tail -1 | cut -d= -f2- | tr -d '[:space:]')"
    fi
    # STAGED_ENV is the FINAL content (payload plus any carried NATS pair),
    # so that is what is compared with the installed file.
    if agent_env_same "$STAGED_ENV" /etc/noo-node-agent.env; then
        ae_state="agent-env=unchanged"
    else
        install -m 600 -o root -g root "$STAGED_ENV" /etc/noo-node-agent.env
        ae_state="agent-env"; need_restart=1
    fi
    rm -f "$STAGED_ENV"
    # The roots the controller declared for this node: reachable by the
    # agent's user, or the agent reports the drive as missing.
    for _k in NOO_DATA_ROOT MODELS_DIR HF_CACHE_DIR; do
        _v="$(grep -E "^$_k=" "$WORK/files/agent-env" | tail -1 | cut -d= -f2-)"
        [ -n "$_v" ] && grant_traverse noo-agent "$_v"
    done
    grant_traverse_flush_missing
    # A root-owned hf-cache/hub under the agent's hf-cache (fresh-controller
    # order: storage step before prep-host made noo-agent): re-owned here.
    hf_hub_reown "$(grep -E '^NOO_DATA_ROOT=' "$WORK/files/agent-env" | tail -1 | cut -d= -f2-)" \
        "$(grep -E '^HF_CACHE_DIR=' "$WORK/files/agent-env" | tail -1 | cut -d= -f2-)"
    applied="$applied $ae_state"
    # The agent's filesystem hold, from the same staged env (agent_protect).
    # A change sets need_restart: the one agent restart at the end.
    agent_protect_apply "$WORK/files/agent-env"
fi

# nats-creds — the node's OWN NATS credential. Applied AFTER
# agent-env deliberately: agent-env replaces /etc/noo-node-agent.env whole,
# so a bundle carrying both must end with the credential merged in, not
# overwritten by it.
#
# The payload names its node. A signed credential for node A must not be
# replayable onto node B — that is the whole point of per-principal users,
# and it is the same guard teardown uses. NODE_ID here is already resolved
# in the bundle-first order above, so an adopted name that differs from the
# hostname is honoured.
if [ -f "$WORK/files/nats-creds" ]; then
    want="$(grep -E '^NODE=' "$WORK/files/nats-creds" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
    [ -n "$want" ] || { echo "noo-apply: nats-creds has no NODE= line — refusing an unbound credential" >&2; NOO_REFUSAL=node_payload_invalid; exit 65; }
    [ "$want" = "$NODE_ID" ] || { echo "noo-apply: nats-creds names '$want' but this node is '$NODE_ID' — refusing" >&2; NOO_REFUSAL=payload_for_other_node; exit 76; }
    grep -qE '^NATS_NODE_USER=.+' "$WORK/files/nats-creds" \
        || { echo "noo-apply: nats-creds lacks NATS_NODE_USER" >&2; NOO_REFUSAL=node_payload_invalid; exit 65; }
    grep -qE '^NATS_NODE_PASSWORD=.+' "$WORK/files/nats-creds" \
        || { echo "noo-apply: nats-creds lacks NATS_NODE_PASSWORD" >&2; NOO_REFUSAL=node_payload_invalid; exit 65; }
    AGENT_ENV=/etc/noo-node-agent.env
    [ -f "$AGENT_ENV" ] || { echo "noo-apply: $AGENT_ENV does not exist — provision this node before rotating its bus credential" >&2; NOO_REFUSAL=not_enrolled; exit 78; }
    TMPENV="$(mktemp)"
    chmod 600 "$TMPENV"
    grep -vE '^(NATS_NODE_USER|NATS_NODE_PASSWORD)=' "$AGENT_ENV" > "$TMPENV" || true
    grep -E '^(NATS_NODE_USER|NATS_NODE_PASSWORD)=' "$WORK/files/nats-creds" >> "$TMPENV"
    # Never leave the agent without its identity: the NODE_ID line that
    # agent-env is refused for lacking must survive this rewrite too.
    grep -qE '^NODE_ID=.+' "$TMPENV" || { echo "noo-apply: merge lost NODE_ID — aborting" >&2; rm -f "$TMPENV"; NOO_REFUSAL=merge_lost_node_id; exit 70; }
    # The MERGED result is compared with the installed env, not the
    # fragment. The harness env below is judged the same way; the kind is
    # `unchanged` only when neither file needed rewriting.
    nc_changed=0
    if ! agent_env_same "$TMPENV" "$AGENT_ENV"; then
        install -m 600 -o root -g root "$TMPENV" "$AGENT_ENV"
        nc_changed=1; need_restart=1
    fi
    rm -f "$TMPENV"
    # The harness is the same principal on the bus: the same
    # pair, merged the same way, into its own env — when it already has one
    # on disk. A node with no installed harness env has no harness YET; if
    # this same bundle also carries harness-env (first harness install),
    # that block below reads this same $WORK/files/nats-creds directly, so
    # the pair still lands — see the harness-env block's comment.
    HARNESS_ENV=/etc/noo-harness.env
    if [ -f "$HARNESS_ENV" ]; then
        TMPH="$(mktemp)"; chmod 600 "$TMPH"
        grep -vE '^(NATS_NODE_USER|NATS_NODE_PASSWORD)=' "$HARNESS_ENV" > "$TMPH" || true
        grep -E '^(NATS_NODE_USER|NATS_NODE_PASSWORD)=' "$WORK/files/nats-creds" >> "$TMPH"
        grep -qE '^NODE_ID=.+' "$TMPH" || { echo "noo-apply: harness env merge lost NODE_ID — aborting" >&2; rm -f "$TMPH"; NOO_REFUSAL=merge_lost_node_id; exit 70; }
        if ! harness_env_same "$TMPH" "$HARNESS_ENV"; then
            install -m 600 -o root -g root "$TMPH" "$HARNESS_ENV"
            nc_changed=1; need_harness_restart=1
        fi
        rm -f "$TMPH"
    fi
    if [ "$nc_changed" = 1 ]; then applied="$applied nats-creds"; else applied="$applied nats-creds=unchanged"; fi
fi

# fleet-secrets — the FLEET-WIDE credentials every node holds.
# Two since an earlier change retired the shared NATS_USER/NATS_PASSWORD pair — a
# node's bus credential is its own, and rides nats-creds above. Same shape as nats-creds directly above, and for the same
# reasons: a dotenv fragment MERGED into the agent env rather than an
# agent-env that replaces it whole. Replacing it whole is what made this a
# push-over-SSH command for so long — the controller cannot render a live
# node's env without also re-deciding its tier, data root and image tag
# from the controller's CURRENT defaults, which is a config change wearing
# a credential's clothes.
#
# The key allowlist below is load-bearing, not tidiness. This file is read
# by systemd as an EnvironmentFile for a root unit, so a fragment that
# could name ANY key could set PATH — the key greps are what keep a
# fleet-secrets payload from being an arbitrary-environment payload.
if [ -f "$WORK/files/fleet-secrets" ]; then
    FS_KEYS='NOO_CLUSTER_SECRET|NOO_NODE_AGENT_TOKEN'
    want="$(grep -E '^NODE=' "$WORK/files/fleet-secrets" | head -1 | cut -d= -f2- | tr -d '[:space:]')"
    [ -n "$want" ] || { echo "noo-apply: fleet-secrets has no NODE= line — refusing an unbound payload" >&2; NOO_REFUSAL=node_payload_invalid; exit 65; }
    [ "$want" = "$NODE_ID" ] || { echo "noo-apply: fleet-secrets names '$want' but this node is '$NODE_ID' — refusing" >&2; NOO_REFUSAL=payload_for_other_node; exit 76; }
    # Every non-comment, non-NODE line must be a fleet key, with a
    # non-empty value. A payload carrying anything else is refused whole
    # rather than silently filtered: a filter would apply the good half of
    # a bundle someone built wrong, and say it succeeded.
    if grep -vE "^(#|NODE=|($FS_KEYS)=.+$|\$)" "$WORK/files/fleet-secrets" | grep -q .; then
        echo "noo-apply: fleet-secrets carries a line that is not a fleet key with a value — refusing" >&2
        NOO_REFUSAL=node_payload_invalid; exit 65
    fi
    grep -qE "^($FS_KEYS)=.+" "$WORK/files/fleet-secrets" \
        || { echo "noo-apply: fleet-secrets names no fleet key — nothing to converge" >&2; NOO_REFUSAL=node_payload_invalid; exit 65; }
    AGENT_ENV=/etc/noo-node-agent.env
    [ -f "$AGENT_ENV" ] || { echo "noo-apply: $AGENT_ENV does not exist — provision this node before converging its credentials" >&2; NOO_REFUSAL=not_enrolled; exit 78; }
    TMPENV="$(mktemp)"
    chmod 600 "$TMPENV"
    # Drop only the keys this payload actually carries: a payload that
    # names one key must not blank the other.
    carried="$(grep -oE "^($FS_KEYS)=" "$WORK/files/fleet-secrets" | tr -d '=' | paste -sd'|' -)"
    grep -vE "^($carried)=" "$AGENT_ENV" > "$TMPENV" || true
    grep -E "^($FS_KEYS)=" "$WORK/files/fleet-secrets" >> "$TMPENV"
    grep -qE '^NODE_ID=.+' "$TMPENV" || { echo "noo-apply: merge lost NODE_ID — aborting" >&2; rm -f "$TMPENV"; NOO_REFUSAL=merge_lost_node_id; exit 70; }
    # Merged result vs the installed env, like nats-creds above.
    fs_unchanged=0
    agent_env_same "$TMPENV" "$AGENT_ENV" && fs_unchanged=1
    if [ "$fs_unchanged" != 1 ]; then
        install -m 600 -o root -g root "$TMPENV" "$AGENT_ENV"
        need_restart=1
    fi
    rm -f "$TMPENV"
    applied="$applied fleet-secrets"
    # (the line above keeps its shape: tests/test_fleet_secret_declarations.py
    # lifts the merge up to it.) Unchanged is reported as its own token.
    [ "$fs_unchanged" != 1 ] || applied="${applied% fleet-secrets} fleet-secrets=unchanged"
fi

# agent-binary — staged then atomically moved, never written in place
if [ -f "$WORK/files/agent-binary" ]; then
    # An ELF for the wrong arch "installs" fine and dies at exec — check now.
    case "$(head -c 20 "$WORK/files/agent-binary" | od -An -tx1 | tr -d ' \n')" in
        7f454c46*) : ;;
        *) echo "noo-apply: agent-binary is not an ELF executable" >&2; NOO_REFUSAL=binary_not_elf; exit 65 ;;
    esac
    if binary_unchanged "$WORK/files/agent-binary" /usr/local/bin/noo-node-agent; then
        applied="$applied agent-binary=unchanged"; note_binary_sha agent-binary "$WORK/files/agent-binary"
    else
        install -m 755 -o root -g root "$WORK/files/agent-binary" /usr/local/bin/noo-node-agent.next
        mv /usr/local/bin/noo-node-agent.next /usr/local/bin/noo-node-agent
        applied="$applied agent-binary"; need_restart=1; note_binary_sha agent-binary "$WORK/files/agent-binary"
    fi
fi

# cli-binary — the noo CLI for the node's user (an earlier change rail work:
# the controller is the update source; `noo upgrade --nodes` puts the
# release asset in every bundle). Installed into the user's ~/.local/bin,
# owned by them; no service restart involved.
if [ -f "$WORK/files/cli-binary" ] && [ -s "$WORK/files/cli-user" ]; then
    CLI_USER="$(tr -d ' \n\r' < "$WORK/files/cli-user")"
    # root is a valid cli-user: a node enrolled by root (a VPS, a root shell,
    # the rehearsal's node2) installed its noo as root, in /root/.local/bin
    # (install.sh's default for root). The "as the user" rule below exists so
    # root never writes into a tree another account controls; for root that
    # tree is root's own. Refusing root failed the whole bundle (exit 65) for
    # every root-enrolled node since 0.6.0 (rc.3 rehearsal, A-pull.key).
    case "$CLI_USER" in
        ''|*[!a-z0-9_.-]*) echo "noo-apply: REFUSED — cli-user '$CLI_USER' is not a valid account name" >&2; NOO_REFUSAL=cli_user_invalid; exit 65 ;;
    esac
    CLI_HOME="$(getent passwd "$CLI_USER" | cut -d: -f6)"
    case "$(head -c 20 "$WORK/files/cli-binary" | od -An -tx1 | tr -d ' \n')" in
        7f454c46*) : ;;
        *) echo "noo-apply: cli-binary is not an ELF executable" >&2; NOO_REFUSAL=binary_not_elf; exit 65 ;;
    esac
    # The installed CLI is hashed AS THE USER too (root must not follow a
    # symlink the user planted); any failure there leaves the hash empty and
    # the CLI is installed.
    _cli_cur=""
    if [ -n "$CLI_HOME" ] && [ -d "$CLI_HOME" ]; then
        _cli_cur="$(runuser -u "$CLI_USER" -- env HOME="$CLI_HOME" sh -c 'sha256sum "$HOME/.local/bin/noo" 2>/dev/null' | awk '{print $1}')" || _cli_cur=""
    fi
    _cli_new="$(sha256sum "$WORK/files/cli-binary" | awk '{print $1}')"
    if [ -n "$CLI_HOME" ] && [ -d "$CLI_HOME" ] && [ -n "$_cli_cur" ] && [ "$_cli_cur" = "$_cli_new" ]; then
        applied="$applied cli-binary=unchanged"; note_binary_sha cli-binary "$WORK/files/cli-binary"
    elif [ -n "$CLI_HOME" ] && [ -d "$CLI_HOME" ]; then
        # Written AS THE USER, never by root into a user-owned tree: root
        # following a symlink the user planted under ~/.local would write
        # (and chown) wherever it pointed ( second review, L4).
        runuser -u "$CLI_USER" -- env HOME="$CLI_HOME" sh -c '
            set -e
            mkdir -p "$HOME/.local/bin"
            cat > "$HOME/.local/bin/noo.next"
            chmod 755 "$HOME/.local/bin/noo.next"
            mv -f "$HOME/.local/bin/noo.next" "$HOME/.local/bin/noo"
            [ -e "$HOME/.local/bin/pai" ] || ln -s noo "$HOME/.local/bin/pai" 2>/dev/null || true
        ' < "$WORK/files/cli-binary" \
            || { echo "noo-apply: cli-binary install as $CLI_USER failed" >&2; NOO_REFUSAL=cli_install_failed; exit 73; }
        applied="$applied cli-binary"; note_binary_sha cli-binary "$WORK/files/cli-binary"
    else
        echo "noo-apply: cli-user '$CLI_USER' has no home — CLI not installed" >&2
    fi
fi

# BEGIN retire_container_env
# The retired container era's compose env (i95). `noo cluster push-secrets`
# once wrote the fleet credentials to ~/pai-assistant/.env; the agent reads
# /etc/noo-node-agent.env and nothing reads the old file, but it still held
# NOO_CLUSTER_SECRET, NOO_NODE_AGENT_TOKEN and the NATS pair at 0644 (node-pi,
# found 2026-09-05). Every bundle that carries the CLI names the node's user,
# so the next upgrade removes it. AS THE USER, like the CLI install above:
# root must not follow a symlink planted in a user's tree. Only a regular file
# holding one of those keys is removed; anything else is left and said.
# The controller's own bundle carries no CLI, so its tree is never touched.
if [ -s "$WORK/files/cli-user" ]; then
    _rce_user="$(tr -d ' \n\r' < "$WORK/files/cli-user")"
    # root included: its own ~/pai-assistant/.env is as stale as anyone's.
    case "$_rce_user" in ''|*[!a-z0-9_.-]*) _rce_user="" ;; esac
    _rce_home=""
    [ -z "$_rce_user" ] || _rce_home="$(getent passwd "$_rce_user" | cut -d: -f6)"
    if [ -n "$_rce_home" ] && [ -d "$_rce_home" ]; then
        _rce_out="$(runuser -u "$_rce_user" -- env HOME="$_rce_home" sh -c '
            f="$HOME/pai-assistant/.env"
            { [ -f "$f" ] && [ ! -L "$f" ]; } || exit 0
            grep -qE "^(NOO_CLUSTER_SECRET|NOO_NODE_AGENT_TOKEN|NATS_USER|NATS_PASSWORD)=" "$f" || { echo kept; exit 0; }
            rm -f "$f" && echo removed
        ' 2>/dev/null)" || _rce_out=""
        case "$_rce_out" in
            removed) applied="$applied container-env-retired" ;;
            kept) echo "noo-apply: $_rce_home/pai-assistant/.env holds no fleet credential — left in place" >&2 ;;
        esac
    fi
fi
# END retire_container_env

# applier is handled in §1b (before the allowlist). Under NOO_APPLY_REEXEC
# this IS the freshly installed applier: count it, or an applier-only
# bundle ends in "contained nothing to apply" (exit 65) after a successful
# self-update — exactly what HOST3 hit on 2026-09-03.
if [ -f "$WORK/files/applier" ]; then
    applied="$applied applier"   # installed by §1b (re-exec) or already this version: a successful apply either way
fi

# fetcher — noo-fetch.sh itself rides the rail (2026-09-03): it is what
# reports apply outcomes back to the controller, so it must be updatable
# without an attended converge.
if [ -f "$WORK/files/fetcher" ]; then
    head -1 "$WORK/files/fetcher" | grep -q '^#!' \
        || { echo "noo-apply: fetcher payload has no shebang" >&2; NOO_REFUSAL=script_payload_invalid; exit 65; }
    grep -q 'noo-fetch' "$WORK/files/fetcher" \
        || { echo "noo-apply: fetcher payload does not look like noo-fetch" >&2; NOO_REFUSAL=script_payload_invalid; exit 65; }
    install -m 755 -o root -g root "$WORK/files/fetcher" /usr/local/bin/noo-fetch.next
    mv /usr/local/bin/noo-fetch.next /usr/local/bin/noo-fetch
    applied="$applied fetcher"
fi

# hostd-binary — upgrade the confined-root daemon over the rail.
# noo-apply is the right owner: hostd cannot swap its own running binary +
# unit, the agent is unprivileged, and this script already runs as root on
# both lanes. Keep .prev, install, let the binary re-render its own unit
# (`install --mode worker` does daemon-reload+enable+restart), then require
# a FRESH heartbeat that advertises swap-agent — i.e. the NEW binary is the
# one running. Failure restores .prev and exits nonzero so the lane reports.
if [ -f "$WORK/files/hostd-binary" ]; then
    case "$(head -c 20 "$WORK/files/hostd-binary" | od -An -tx1 | tr -d ' \n')" in
        7f454c46*) : ;;
        *) echo "noo-apply: hostd-binary is not an ELF executable" >&2; NOO_REFUSAL=binary_not_elf; exit 65 ;;
    esac
    HOSTD=/usr/local/bin/noo-hostd
    HB=/var/lib/noo-node-agent/spool/hostd.heartbeat.json
    if binary_unchanged "$WORK/files/hostd-binary" "$HOSTD"; then
        # Same bytes as the running helper: nothing to swap, no `install`
        # (which restarts the unit), no heartbeat wait, no revert to arm.
        applied="$applied hostd-binary=unchanged"; note_binary_sha hostd-binary "$WORK/files/hostd-binary"
    else
        # Downgrade floor for the root helper ( review L3): never
        # replace an installed hostd with one of a lower generation marker.
        _hg_new="$(hostd_generation_of "$WORK/files/hostd-binary")"
        _hg_cur="$(hostd_generation_of "$HOSTD")"
        if [ "$_hg_new" -lt "$_hg_cur" ]; then
            echo "noo-apply: REFUSED — hostd-binary is generation $_hg_new, older than the installed one ($_hg_cur)" >&2
            logger -t noo-apply "REFUSED hostd-binary downgrade ($_hg_new < $_hg_cur)" 2>/dev/null || true
            NOO_REFUSAL=hostd_downgrade; exit 65
        fi
        [ -f "$HOSTD" ] && cp -f "$HOSTD" "$HOSTD.prev"
        install -m 755 -o root -g root "$WORK/files/hostd-binary" "$HOSTD.next"
        mv "$HOSTD.next" "$HOSTD"
        if ! "$HOSTD" install --mode worker >/dev/null 2>&1; then
            echo "noo-apply: new hostd failed to install — restoring previous" >&2
            [ -f "$HOSTD.prev" ] && { mv "$HOSTD.prev" "$HOSTD"; "$HOSTD" install --mode worker >/dev/null 2>&1 || true; }
            NOO_REFUSAL=hostd_install_failed; exit 65
        fi
        hostd_ok=0
        start_epoch=$(date +%s)
        hb_said=""
        for _ in $(seq 1 20); do
            if [ -f "$HB" ]; then
                hb_mtime=$(stat -c %Y "$HB" 2>/dev/null || echo 0)
                # `status` reads the heartbeat by noo-hostd's rule for its files,
                # and names the ops in it or the reason it is not read.
                if [ "$hb_mtime" -ge "$start_epoch" ] \
                    && hb_said="$("$HOSTD" status --spool "${HB%/*}" 2>&1)" \
                    && printf '%s\n' "$hb_said" | grep -q 'swap-agent'; then
                    hostd_ok=1
                    break
                fi
            fi
            sleep 3
        done
        if [ "$hostd_ok" = 1 ]; then
            rm -f "$HOSTD.prev"
            applied="$applied hostd-binary"; note_binary_sha hostd-binary "$WORK/files/hostd-binary"
            logger -t noo-apply "hostd upgraded (fresh heartbeat from the new binary)" 2>/dev/null || true
        else
            echo "noo-apply: new hostd produced no fresh heartbeat in 60s${hb_said:+ ($hb_said)} — REVERTING" >&2
            [ -f "$HOSTD.prev" ] && { mv "$HOSTD.prev" "$HOSTD"; "$HOSTD" install --mode worker >/dev/null 2>&1 || true; }
            NOO_REFUSAL=hostd_install_failed; exit 65
        fi
    fi
fi

# restart-backends — recreate/restart node-side backend containers after a
# cert or config change (fu72 #3's missing half: the 2026-08-20 vLLM
# silent-plain-HTTP incident had NO rail-driven restart). Payload = one
# container name per line, noo- prefix + safe charset enforced.
if [ -f "$WORK/files/restart-backends" ]; then
    while IFS= read -r svc; do
        [ -n "$svc" ] || continue
        case "$svc" in
            noo-*) : ;;
            *) echo "noo-apply: restart-backends refused '$svc' (must be noo-*)" >&2; NOO_REFUSAL=restart_backends_invalid; exit 65 ;;
        esac
        printf '%s' "$svc" | grep -qE '^[a-z0-9-]+$' \
            || { echo "noo-apply: restart-backends refused '$svc' (bad charset)" >&2; NOO_REFUSAL=restart_backends_invalid; exit 65; }
        if docker restart -- "$svc" >/dev/null 2>&1; then
            logger -t noo-apply "restarted backend $svc" 2>/dev/null || true
        else
            echo "noo-apply: docker restart $svc failed (not running here?)" >&2
        fi
    done < "$WORK/files/restart-backends"
    applied="$applied restart-backends"
fi

# host-telemetry — see host_telemetry_apply above. A FIXED operation: the
# payload may carry NOTHING but the node's own name (`NODE=<name>`, the second
# lock beside the signed header). No script, command, path or value travels in
# it, so the kind cannot do more than set TS_NO_LOGS_NO_SUPPORT=true in
# /etc/default/tailscaled and restart tailscaled; anything else is refused.
if [ -f "$WORK/files/host-telemetry" ]; then
    host_telemetry_payload_ok "$WORK/files/host-telemetry" "$NODE_ID" || exit $?
    host_telemetry_apply || exit $?
    applied="$applied host-telemetry"
fi

# netns-unit — see netns_unit: the controller's self-node renders
# noo-netns-restore.service from its own template; the kind carries only the
# install owner and root, judged there.
if [ -f "$WORK/files/netns-unit" ]; then
    netns_unit_apply "$WORK/files/netns-unit"
fi

# agent-unit — first install is what turns a prepped host into a NODE
if [ -f "$WORK/files/agent-unit" ]; then
    grep -q '^\[Service\]' "$WORK/files/agent-unit" \
        || { echo "noo-apply: agent-unit has no [Service] section" >&2; NOO_REFUSAL=unit_shape; exit 65; }
    [ -f /etc/systemd/system/noo-node-agent.service ] || fresh_unit=1
    # Identical unit (bytes, 644, root:root): no rewrite, no daemon-reload,
    # no restart. A first install (no file) is never "unchanged".
    if config_unchanged "$WORK/files/agent-unit" /etc/systemd/system/noo-node-agent.service 644 root:root; then
        applied="$applied agent-unit=unchanged"
    else
        install -m 644 -o root -g root "$WORK/files/agent-unit" /etc/systemd/system/noo-node-agent.service
        applied="$applied agent-unit"; need_daemon_reload=1; need_restart=1
    fi
fi

# ── the harness: the loop beside this node's model, delivered
# like the agent and run as its own user. Three kinds; any subset may ride.
#
# harness-env — root-only, read by pid 1. Refused without NODE_ID for the
# same reason agent-env is.
#
# The rendered file may carry an empty NATS pair: the harness is the same
# bus principal as the node agent, so the controller does not
# always know a credential to render here. If the incoming file has no
# password, the pair is taken from, in order:
#   1. this bundle's OWN files/nats-creds, if present — the common first-
#      provision case, where a fresh rotation and the harness's first
#      install ride the same bundle. The nats-creds block above already
#      tried to merge into $HARNESS_ENV, but on a first harness install
#      that file does not exist yet at that point, so nothing landed there;
#      reading the bundle payload directly here is what actually closes it.
#      (Newcomer rehearsal 2026-09-28: without this, the harness installed
#      with NODE_ID and no password, connected to NATS anonymously, and
#      crash-looped on "authorization violation" until an operator ran
#      `noo cluster nats-creds rotate <node>` by hand.)
#   2. the existing /etc/noo-harness.env — an earlier nats-creds already
#      merged a pair in; a config refresh must not log the harness out.
#   3. /etc/noo-node-agent.env — same principal, so the agent's own pair is
#      a valid fallback when nothing harness-specific is on disk yet.
# Anonymous is never the fallback: better to keep whatever pair is
# reachable than boot a harness the bus will refuse.
if [ -f "$WORK/files/harness-env" ]; then
    grep -qE '^NODE_ID=.+' "$WORK/files/harness-env" \
        || { echo "noo-apply: harness-env lacks NODE_ID — refusing a config that boots an anonymous harness" >&2; NOO_REFUSAL=env_shape; exit 65; }
    HARNESS_ENV=/etc/noo-harness.env
    TMPH=""
    if grep -qE '^NATS_NODE_PASSWORD=.+' "$WORK/files/harness-env"; then
        HE_FINAL="$WORK/files/harness-env"
    else
        NATS_SRC=""
        if [ -f "$WORK/files/nats-creds" ] && grep -qE '^NATS_NODE_PASSWORD=.+' "$WORK/files/nats-creds"; then
            NATS_SRC="$WORK/files/nats-creds"
        elif [ -f "$HARNESS_ENV" ] && [ -n "$(agent_env_secret "$HARNESS_ENV" NATS_NODE_PASSWORD)" ]; then
            # Through a NATS_NODE_PASSWORD_FILE pointer too (an earlier change:
            # the harness env is converted like the agent's), in the same
            # $WORK shape as the agent fallback below.
            NATS_SRC="$WORK/harness-nats-pair"
            { grep -E '^NATS_NODE_USER=' "$HARNESS_ENV" | tail -1
              printf 'NATS_NODE_PASSWORD=%s\n' "$(agent_env_secret "$HARNESS_ENV" NATS_NODE_PASSWORD)"; } > "$NATS_SRC"
        elif [ -f /etc/noo-node-agent.env ] && [ -n "$(agent_env_secret /etc/noo-node-agent.env NATS_NODE_PASSWORD)" ]; then
            # The agent env may hold a NATS_NODE_PASSWORD_FILE pointer
            # (agent_secret_files): read through it, into $WORK (0700, gone
            # at exit), in the shape the lines below take.
            NATS_SRC="$WORK/agent-nats-pair"
            { grep -E '^NATS_NODE_USER=' /etc/noo-node-agent.env | tail -1
              printf 'NATS_NODE_PASSWORD=%s\n' "$(agent_env_secret /etc/noo-node-agent.env NATS_NODE_PASSWORD)"; } > "$NATS_SRC"
        fi
        TMPH="$(mktemp)"; chmod 600 "$TMPH"
        grep -vE '^(NATS_NODE_USER|NATS_NODE_PASSWORD)=' "$WORK/files/harness-env" > "$TMPH"
        [ -n "$NATS_SRC" ] && grep -E '^(NATS_NODE_USER|NATS_NODE_PASSWORD)=' "$NATS_SRC" >> "$TMPH"
        HE_FINAL="$TMPH"
        unset NATS_SRC
    fi
    # HE_FINAL is the FINAL content (payload, or payload plus the resolved
    # NATS pair); an identical installed env is left alone.
    if harness_env_same "$HE_FINAL" "$HARNESS_ENV"; then
        applied="$applied harness-env=unchanged"
    else
        install -m 600 -o root -g root "$HE_FINAL" "$HARNESS_ENV"
        applied="$applied harness-env"; need_harness_restart=1
    fi
    [ -z "$TMPH" ] || rm -f "$TMPH"
fi

# harness-binary — the gateway binary (the harness is its subcommand);
# staged then atomically moved, ELF-checked like agent-binary.
if [ -f "$WORK/files/harness-binary" ]; then
    case "$(head -c 20 "$WORK/files/harness-binary" | od -An -tx1 | tr -d ' \n')" in
        7f454c46*) : ;;
        *) echo "noo-apply: harness-binary is not an ELF executable" >&2; NOO_REFUSAL=binary_not_elf; exit 65 ;;
    esac
    if binary_unchanged "$WORK/files/harness-binary" /usr/local/bin/noo-gateway; then
        applied="$applied harness-binary=unchanged"; note_binary_sha harness-binary "$WORK/files/harness-binary"
    else
        install -m 755 -o root -g root "$WORK/files/harness-binary" /usr/local/bin/noo-gateway.next
        mv /usr/local/bin/noo-gateway.next /usr/local/bin/noo-gateway
        applied="$applied harness-binary"; need_harness_restart=1; note_binary_sha harness-binary "$WORK/files/harness-binary"
    fi
fi

# harness-unit — first install creates the user. NO sudo grant: see below.
#
# The user: `noo-harness`, system, no login, primary group `noo-harness`
# (its own), and in NO other group — not docker, which is root on the host,
# and not noo-agent (i119). It used to be in noo-agent to read the node's
# certificate and key (0640 root:noo-agent); it reads its own copy now
# (the harness-pair step below), so a foreign CLI that escaped its jail still meets a
# uid and gid that can read none of the agent's key material. A node
# upgrading from that layout is moved: primary group switched, noo-agent
# membership dropped, its secret files' group carried over.
#
# The lifecycle used to be a sudoers drop-in letting noo-agent run
# `systemctl start|stop|restart noo-harness`. It COULD NOT WORK and is now
# removed, not merely unused: noo-node-agent.service runs with
# NoNewPrivileges=true, which makes setuid binaries
# inert, so sudo can never elevate whatever the drop-in says. host3 proved
# it on 2026-09-19 with sudo's own words. The agent now asks noo-hostd —
# already root on this node, already running systemctl for restart-agent —
# for the named ops `harness-start` / `harness-stop`, which take no unit
# name from the caller. Fewer grants after the fix than before.
#
# An existing drop-in from an earlier release is DELETED here, so a node
# that upgrades does not keep a standing root grant nothing uses.
#
# Installed, daemon-reloaded, NOT enabled: the agent's reconcile starts it
# when a placement says so, after a reboot too.
if [ -f "$WORK/files/harness-unit" ]; then
    grep -q '^\[Service\]' "$WORK/files/harness-unit" \
        || { echo "noo-apply: harness-unit has no [Service] section" >&2; NOO_REFUSAL=unit_shape; exit 65; }
    grep -qE '^User=noo-harness$' "$WORK/files/harness-unit" \
        || { echo "noo-apply: harness-unit does not run as noo-harness — refusing" >&2; NOO_REFUSAL=unit_shape; exit 65; }
    grep -qiE '^SupplementaryGroups=.*docker' "$WORK/files/harness-unit" \
        && { echo "noo-apply: harness-unit grants the docker group — refusing" >&2; NOO_REFUSAL=unit_shape; exit 65; }
    getent group noo-agent >/dev/null || { echo "noo-apply: group noo-agent is missing — this host was not prepped as a node" >&2; NOO_REFUSAL=not_enrolled; exit 78; }
    getent group noo-harness >/dev/null || groupadd --system noo-harness
    id -u noo-harness >/dev/null 2>&1 \
        || useradd --system --shell /usr/sbin/nologin --no-create-home --gid noo-harness noo-harness
    [ "$(id -gn noo-harness)" = noo-harness ] || usermod -g noo-harness noo-harness
    # Never let an earlier hand-edit leave it in docker; never leave it in
    # noo-agent (i119).
    for _hg in docker noo-agent; do
        if id -nG noo-harness | tr ' ' '\n' | grep -qx "$_hg"; then
            gpasswd -d noo-harness "$_hg" >/dev/null
        fi
    done
    # Its secret files (agent_secret_files, below) were written with its
    # primary group, which was noo-agent: the directory is 0750, so it must
    # follow the group or the harness loses its own secrets.
    [ -d /etc/noo/harness-secrets ] && chgrp -R noo-harness /etc/noo/harness-secrets
    # Retire the grant that could never be used. Left behind it would be a
    # standing NOPASSWD root rule for a path nothing takes.
    rm -f /etc/sudoers.d/noo-harness-lifecycle /etc/sudoers.d/noo-harness-lifecycle.next
    # Identical unit (bytes, 644, root:root): no rewrite, no daemon-reload,
    # no harness restart. The user/group/sudoers hygiene above and below runs
    # either way.
    if config_unchanged "$WORK/files/harness-unit" /etc/systemd/system/noo-harness.service 644 root:root; then
        applied="$applied harness-unit=unchanged"
    else
        install -m 644 -o root -g root "$WORK/files/harness-unit" /etc/systemd/system/noo-harness.service
        applied="$applied harness-unit"; need_daemon_reload=1; need_harness_restart=1
    fi
fi

# harness-pair — the harness's OWN copy of the node pair (i119), which
# NOO_TLS_CERT / NOO_TLS_KEY in /etc/noo-harness.env name: copied from the
# agent's pair as installed above (the same bundle files, or the pair
# already on the node when this bundle carried none), root:noo-harness 0640
# under a 0750 root:noo-harness directory. Only where the harness exists (its
# group does); an identical copy is left alone and restarts nothing.
if getent group noo-harness >/dev/null 2>&1; then
    install -d -m 750 -o root -g noo-harness "$PKI/harness"
    for _nk in node.crt node.key; do
        [ -f "$PKI/nodes/$NODE_ID/$_nk" ] || continue
        if ! config_unchanged "$PKI/nodes/$NODE_ID/$_nk" "$PKI/harness/$_nk" 640 root:noo-harness; then
            install -m 640 -o root -g noo-harness "$PKI/nodes/$NODE_ID/$_nk" "$PKI/harness/$_nk"
            applied="$applied harness-$_nk"; need_harness_restart=1
        fi
    done
fi

# harness-egress — the harness unit is held off the internet (see
# harness_egress). Only where this bundle carries the harness's unit or env
# and the unit is installed: a node without the harness gets nothing.
if [ -f "$HE_UNIT" ] && { [ -f "$WORK/files/harness-unit" ] || [ -f "$WORK/files/harness-env" ]; }; then
    harness_egress_apply
fi

# vendor-cli — see vendor_install: every slot the bundle carries. No
# harness restart: the harness execs the CLI through its wrapper per turn,
# and the agent's vendor-CLI check reads the PATH on each reconcile.
vendor_apply "$WORK/files" || exit $?

[ -n "$applied" ] || { echo "noo-apply: signed bundle contained nothing to apply" >&2; NOO_REFUSAL=bundle_empty; exit 65; }

# Last env write of this apply: every merge above wrote plain lines, and the
# agent binary (if this bundle carried one) is installed — see
# agent_secret_files. The owner is the unit's User= (provision --local falls
# back to root on a host with no noo-agent user).
ASF_OWNER="$(asf_owner)"
agent_secret_files /etc/noo-node-agent.env /etc/noo/agent-secrets /usr/local/bin/noo-node-agent \
    "$ASF_OWNER" /etc/noo-node-agent.env.container-backup || exit $?
if [ "$ASF_CHANGED" = 1 ]; then need_restart=1; fi
# The harness env, the same way: its binary is the gateway,
# judged by its OWN marker, and its files are the noo-harness user's under
# their own directory — the agent's are 0600 to noo-agent, which the harness
# cannot read. No noo-harness user means no harness can run here: nothing to
# convert. Both roll orders are safe for the same reasons as the agent's.
if [ -f /etc/noo-harness.env ] && id -u noo-harness >/dev/null 2>&1; then
    agent_secret_files /etc/noo-harness.env /etc/noo/harness-secrets /usr/local/bin/noo-gateway \
        noo-harness "" "$HARNESS_SECRET_KEYS" "$HARNESS_SECRET_CAPABILITY" || exit $?
    if [ "$ASF_CHANGED" = 1 ]; then need_harness_restart=1; fi
fi
# Every install above succeeded: raise the release floor to what §1c verified.
release_floor_write "$RELEASE_OK_VERSION" "$RELEASE_OK_STACK"
# A bundle with no agent-env: say whether the node's installed protection
# matches its agent config and is loaded (agent_protect_rereport). Here, after
# the empty-bundle refusal, so the tag is only ever added to a bundle that
# applied something. Report only; nothing is written.
[ -f "$WORK/files/agent-env" ] || agent_protect_rereport /etc/noo-node-agent.env
logger -t noo-apply "applied:$applied (node=$NODE_ID, verified-by=$SIG_VIA)" 2>/dev/null || true
echo "applied:$applied"
echo "verified-by: $SIG_VIA"
# The CA-signed compatibility arm is gone. Printed so an
# operator reading the controller's copy of this report (`noo cluster
# provision <node> --wait`) sees the lane's state from the applier itself.
echo "ca-lane: retired"
# noo-fetch.service's start timeout, for nodes enrolled before prep-host wrote
# it (see fetch_unit_timeout). After every install and the floor: it never
# changes what this apply did.
fetch_unit_timeout_apply
# noo-addons-after-boot.service's bounds, for a controller onboarded before
# them (see addons_unit_bounds). Same place, same reason.
addons_unit_bounds_apply


# ── 4. Orchestrate — the agent must LOAD what changed ─────
# BEGIN harness_restart (tests/ci/harness-egress-systemd.sh runs this block)
[ "$need_daemon_reload" = 1 ] && systemctl daemon-reload
# The harness is restarted only if it is RUNNING: a placement the agent has
# not made (or has withdrawn) must not be started by a config refresh.
if [ "${need_harness_restart:-0}" = 1 ] && systemctl is-active --quiet noo-harness 2>/dev/null; then
    systemctl restart noo-harness
    applied="$applied (harness restarted)"
fi
# END harness_restart
if [ "$fresh_unit" = 1 ]; then
    # First install on this host: the old containerised agent may still hold
    # :8081, and a unit that cannot bind restarts forever while the container
    # keeps serving — the cutover failure the ansible task documents. Stop it
    # first, then enable --now.
    docker stop noo-node-agent >/dev/null 2>&1 || true
    docker update --restart=no noo-node-agent >/dev/null 2>&1 || true
    systemctl enable --now noo-node-agent
    # Poll: a fresh agent needs several seconds to connect NATS, complete
    # the mTLS handshake, and register — "activating" is normal mid-startup,
    # not a failure. A single 3s is-active false-failed a healthy birth.
    for _ in $(seq 1 20); do
        systemctl is-active --quiet noo-node-agent && break
        sleep 2
    done
    systemctl is-active noo-node-agent
elif [ "$need_restart" = 1 ]; then
    systemctl restart noo-node-agent
    # Poll: a fresh agent needs several seconds to connect NATS, complete
    # the mTLS handshake, and register — "activating" is normal mid-startup,
    # not a failure. A single 3s is-active false-failed a healthy birth.
    for _ in $(seq 1 20); do
        systemctl is-active --quiet noo-node-agent && break
        sleep 2
    done
    systemctl is-active noo-node-agent
else
    echo "no service-affecting kinds — agent left as-is"
fi

# ── 5. Companions ride the new agent binary (replaces hostd's swap-time restart)
# A sensor companion (the compose `sensors` profile, `<prefix>-node-agent-sensors`)
# may bind-mount the HOST agent binary; the rail just replaced that file, so the
# container needs a restart to run it. What is restarted is decided HERE, from
# this host, never from the bundle: a container qualifies only if its name has
# the shipped shape AND it bind-mounts /usr/local/bin/noo-node-agent. If the
# root-owned noo-hostd unit still declares NOO_HOSTD_COMPANION_CONTAINERS (the
# old swap path's list), only those names are considered — each still held to
# the same shape and mount test. A restart failure does not fail the apply (the
# host agent is healthy); it is loud, and `noo cluster verify`'s `companions`
# row shows the skew.
# BEGIN companion_restart
COMPANION_SHAPE='^[a-z0-9][a-z0-9_.-]*-node-agent-sensors$'
companion_restart() {
    command -v docker >/dev/null 2>&1 || return 0
    _declared="$(systemctl show -p Environment --value noo-hostd 2>/dev/null | tr ' ' '\n' \
        | sed -n 's/^NOO_HOSTD_COMPANION_CONTAINERS=//p' | tr ',' ' ')"
    if [ -n "$_declared" ]; then
        _cands="$_declared"
    else
        _cands="$(docker ps -a --format '{{.Names}}' 2>/dev/null || true)"
    fi
    for _c in $_cands; do
        printf '%s\n' "$_c" | grep -qE "$COMPANION_SHAPE" || continue
        docker inspect -f '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' "$_c" 2>/dev/null \
            | grep -qx '/usr/local/bin/noo-node-agent' || continue
        if docker restart "$_c" >/dev/null 2>&1; then
            echo "companion: $_c restarted onto the new agent binary"
            logger -t noo-apply "companion $_c restarted onto the new agent binary" 2>/dev/null || true
        else
            echo "noo-apply: ALERT — companion $_c did not restart; it runs the PREVIOUS agent binary until restarted" >&2
            logger -t noo-apply "ALERT companion $_c restart failed (version skew)" 2>/dev/null || true
        fi
    done
    return 0
}
# END companion_restart
case " $applied " in
    *" agent-binary "*) companion_restart ;;
esac
# BEGIN report_installed_binaries
# A binary kind this bundle did NOT carry is still installed here: state its
# sha too. The controller leaves a kind out of a bundle only when the node's
# last report names its exact bytes (node_runs_asset), and only kinds handled
# in THIS apply used to be reported, so a kind left out of bundle N went
# unreported in report N and was carried again in bundle N+1: the skip
# flip-flopped roll by roll. This is still the node's own statement of what
# is installed; a kind this apply carried is already recorded and is not
# restated. A missing file or a symlink states nothing (the next bundle then
# carries the kind, as before).
report_installed() {
    case " $binary_shas " in *" $1="*) return 0 ;; esac
    if [ -f "$2" ] && [ ! -L "$2" ]; then note_binary_sha "$1" "$2"; fi
    return 0
}
report_installed agent-binary /usr/local/bin/noo-node-agent
report_installed hostd-binary /usr/local/bin/noo-hostd
report_installed harness-binary /usr/local/bin/noo-gateway
# The CLI is the user's file: hashed AS that user, exactly as the CLI block
# does (root must never follow a link the user planted), and only when the
# bundle names the user.
case " $binary_shas " in
    *" cli-binary="*) ;;
    *)
        if [ -f "$WORK/files/cli-user" ]; then
            _ri_u="$(tr -d ' \n\r' < "$WORK/files/cli-user")"
            _ri_h=""
            [ -z "$_ri_u" ] || _ri_h="$(getent passwd "$_ri_u" | cut -d: -f6)"
            if [ -n "$_ri_h" ] && [ -d "$_ri_h" ]; then
                _ri_s="$(runuser -u "$_ri_u" -- env HOME="$_ri_h" sh -c 'sha256sum "$HOME/.local/bin/noo" 2>/dev/null' | awk '{print $1}')" || _ri_s=""
                [ -z "$_ri_s" ] || binary_shas="$binary_shas cli-binary=$_ri_s"
            fi
        fi
        ;;
esac
# The vendor CLIs this node has, by name (see vendor_report_installed).
vendor_report_installed
# END report_installed_binaries
# The release check's state (i908), for `noo cluster verify`'s `release check`
# row: this applier's generation and the floor it now holds.
echo "release-check: generation=$NOO_APPLY_GENERATION release=$(release_floor_of release-final | grep . || echo none) release-prev=$(release_floor_of release-prev | grep . || echo none) stack=$(release_floor_of stack-final | grep . || echo none) stack-prev=$(release_floor_of stack-prev | grep . || echo none) verifier=${RELEASE_VERIFIER:-none}"
# Last line of the apply, so the fetcher's tail of this log always carries it.
[ -z "$binary_shas" ] || echo "binary-sha:$binary_shas"
