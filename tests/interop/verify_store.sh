#!/usr/bin/env bash
# verify_store.sh <store_dir> <expected_manifest>
#
# Checks a SEFS store (ours or another group's) against a manifest with one line per file:
#     user:password:filename:sha256        (lines starting with # are comments)
# Runs "sefs health", then exports every listed file and compares its SHA256.
# The store is only read. Exit code 0 = everything passed, 1 = something failed.
# SEFS_BIN selects the sefs program (default: build/sefs).
set -u
export LC_ALL=C
umask 077

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=$(realpath "${SEFS_BIN:-$ROOT/build/sefs}")
die() { echo "verify_store: $1" >&2; exit 1; }
[ $# -eq 2 ]  || die "usage: verify_store.sh <store_dir> <expected_manifest>"
[ -x "$BIN" ] || die "sefs program not found, run make first"
[ -d "$1" ]   || die "store directory not found"
[ -r "$2" ]   || die "manifest not found"

SEFS_STORE=$(cd "$1" && pwd)
export SEFS_STORE
MANIFEST=$2
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0; files=0
ok()  { pass=$((pass + 1)); echo "PASS  $1"; }
bad() { fail=$((fail + 1)); echo "FAIL  $1"; }

if err=$("$BIN" health 2>&1 < /dev/null); then ok "health"; else bad "health ($err)"; fi

while IFS=: read -r user password file want extra || [ -n "${user:-}" ]; do
    user=${user%$'\r'}
    case $user in ''|'#'*) continue ;; esac
    files=$((files + 1))
    want=${want%$'\r'}
    want=${want,,}                               # accept uppercase hex
    if [[ -n $extra || ! $want =~ ^[0-9a-f]{64}$ ]]; then
        bad "manifest entry $files is malformed"
        continue
    fi
    rm -f "$TMP/out"
    if ! err=$(SEFS_PASSWORD=$password "$BIN" export "$user" "$file" "$TMP/out" 2>&1 < /dev/null)
    then
        bad "$file ($err)"
    elif [ "$(sha256sum < "$TMP/out" | cut -d' ' -f1)" = "$want" ]; then
        ok "$file"
    else
        bad "$file (SHA256 differs)"
    fi
done < "$MANIFEST"

[ "$files" -gt 0 ] || bad "the manifest lists no files"
echo "verify_store: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
