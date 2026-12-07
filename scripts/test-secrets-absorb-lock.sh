#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

# The store absorb script holds the secrets store lock across its whole
# read-modify-write: with another writer holding secrets/.env.sops.lock it
# waits, gives up after NOO_STORE_LOCK_WAIT with the store untouched, and
# runs normally once the lock is free. Runs against a stub `sops`; needs no
# real store, key or network.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
command -v flock >/dev/null 2>&1 || { echo "SKIP: flock not installed"; exit 0; }
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/secrets"
cat > "$W/bin/sops" <<'STUB'
#!/usr/bin/env bash
# Stub: `-d` prints a store that already holds the key; `-e -i` does nothing.
case " $* " in
  *" -d "*) printf 'A=1\nNOO_FILECRED_GOOGLE_CHAT_B64=x\n' ;;
esac
exit 0
STUB
chmod +x "$W/bin/sops"
printf 'sops-ciphertext\n' > "$W/secrets/env.sops"
printf '{"type":"service_account"}\n' > "$W/secrets/service_account_key.json"
printf 'GOOGLE_CHAT_KEY_FILE=./secrets/service_account_key.json\n' > "$W/.env"
before="$(cksum < "$W/secrets/env.sops")"

run() { ( cd "$W" && PATH="$W/bin:$PATH" NOO_STORE_LOCK_WAIT="$1" bash "${ABSORB_SCRIPT:-$HERE/noo-secrets-absorb-files.sh}" --keep-source ); }

# The script creates the lock from nothing owner-only, whatever the caller's
# umask: the verify row rejects a lock wider than the store.
[ ! -e "$W/secrets/.env.sops.lock" ] || { echo "FAIL: the lock exists before the first run"; exit 1; }
chmod 600 "$W/secrets/env.sops"
out="$( umask 022; run 5 2>&1 )" || { echo "FAIL: the first run failed"; echo "$out"; exit 1; }
mode="$(stat -c %a "$W/secrets/.env.sops.lock")"
[ "$mode" = 600 ] || { echo "FAIL: the lock was created with mode $mode under umask 022, not 600"; exit 1; }
[ ! -s "$W/secrets/.env.sops.lock" ] || { echo "FAIL: the lock is not empty"; exit 1; }
before="$(cksum < "$W/secrets/env.sops")"

# Another writer holds the lock: the script refuses after the wait, untouched.
( exec 8>>"$W/secrets/.env.sops.lock"; flock -x 8; sleep 6 ) &
holder=$!
sleep 1
if out="$(run 1 2>&1)"; then
    echo "FAIL: the script ran while another writer held the store lock"; echo "$out"; exit 1
fi
case "$out" in *"secrets store lock"*"nothing written"*) ;; *) echo "FAIL: no clear message: $out"; exit 1 ;; esac
[ "$(cksum < "$W/secrets/env.sops")" = "$before" ] || { echo "FAIL: the store changed while the lock was held"; exit 1; }
wait "$holder" || true

# The lock is free: it runs to the end.
out="$(run 5 2>&1)" || { echo "FAIL: the script did not run with the lock free"; echo "$out"; exit 1; }
case "$out" in *"absorbed"*) ;; *) echo "FAIL: unexpected output: $out"; exit 1 ;; esac
echo "PASS: the absorb script holds the store lock"
