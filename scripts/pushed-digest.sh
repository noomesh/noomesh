#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

# Print the manifest digest of a pushed image, or fail.
#
#   d="$(scripts/pushed-digest.sh ghcr.io/noomesh/<image>:<tag>)"
#
# The registry is read through scripts/retry-registry.sh (bounded retries on
# transient errors; RETRY_ATTEMPTS and RETRY_DELAY apply). The one line on
# stdout is `sha256:` and 64 lowercase hex characters. Anything else, a failed
# read included, exits non-zero with nothing on stdout, so a caller under
# `set -e` records nothing. What the registry said goes to stderr.
set -euo pipefail

[ $# -eq 1 ] && [ -n "$1" ] || { echo "usage: $0 <image ref>" >&2; exit 2; }
ref="$1"

rc=0
out="$("$(dirname "$0")/retry-registry.sh" docker buildx imagetools inspect "$ref" --format '{{json .Manifest.Digest}}')" || rc=$?
# The helper's output carries the warnings of earlier attempts: the digest is
# the last line.
last="${out##*$'\n'}"
digest="${last#\"}"
digest="${digest%\"}"

if [ "$rc" -ne 0 ] || ! [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
    printf '%s\n' "$out" >&2
    echo "::error::no digest read for $ref (exit $rc): nothing is recorded" >&2
    exit 1
fi
if [ "$out" != "$last" ]; then
    printf '%s\n' "${out%$'\n'*}" >&2
fi
printf '%s\n' "$digest"
