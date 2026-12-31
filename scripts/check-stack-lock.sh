#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

# Check every line of the release's assembled lock files before they are signed.
#
#   scripts/check-stack-lock.sh stack-<tag>.lock stack-<tag>.bases
#
# A line is one of the kinds the `lock` job of images-release.yml writes. An
# image line carries a full sha256 digest; the other kinds are comments and the
# provenance rows. Any other line, or an empty file, exits non-zero and names
# the image or row, so nothing is signed.
set -euo pipefail
export LC_ALL=C

[ $# -gt 0 ] || { echo "usage: $0 <lock file>..." >&2; exit 2; }

d='sha256:[0-9a-f]{64}'
name='[a-z0-9][a-z0-9-]*'
base="[a-z0-9._/:-]+=$d"
kinds=(
    '^#.*$'
    "^$name@$d\$"
    "^source:$name@[0-9a-f]{40}\$"
    "^retagged-from:stack-v[0-9]+\\.[0-9]+\\.[0-9]+(-rc\\.[0-9]+)?@[0-9a-f]{40}\$"
    "^staged-from:$name@[0-9T:Z-]+\$"
    "^staged-base:$name=$base(;$base)*\$"
)

bad=0
for file in "$@"; do
    [ -s "$file" ] || { echo "::error::$file is missing or empty: not signed"; bad=1; continue; }
    while IFS= read -r line || [ -n "$line" ]; do
        ok=0
        for kind in "${kinds[@]}"; do
            if [[ $line =~ $kind ]]; then ok=1; break; fi
        done
        [ "$ok" = 1 ] && continue
        echo "::error::$file: the line for '${line%%@*}' carries no valid digest or is of no known kind: '$line'"
        bad=1
    done < "$file"
done
exit "$bad"
