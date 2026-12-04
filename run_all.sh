#!/usr/bin/env bash
# run_all.sh - build SEFS Group 4, run every test, show a live CLI demo, and (if set up) Part B.
#
#   ./run_all.sh                  build, make test, make valgrind, CLI demo, Part B --small
#   ./run_all.sh --no-valgrind    the same without the (slow) valgrind step
#
# Prints a PASS / FAIL / SKIP summary at the end and exits 1 if any step failed.
# The demo runs in a temporary store that is deleted at the end; the demo password is random
# and passed through the SEFS_PASSWORD environment variable, never on the command line.
# Part B runs only if the Python venv exists (make ml-setup); its output also goes to the
# temporary directory, so the committed ml/results/ is never overwritten.
set -u
cd "$(dirname "$0")"

VALGRIND=1
for arg in "$@"; do
  case "$arg" in
    --no-valgrind) VALGRIND=0 ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "usage: $0 [--no-valgrind]" >&2; exit 2 ;;
  esac
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
STEPS=()      # "STATUS|name"
FAILED=0

record() {    # record STATUS name
  STEPS+=("$1|$2")
  [ "$1" = FAIL ] && FAILED=1
  return 0
}
banner() { printf '\n========== %s ==========\n' "$1"; }

# ---------------------------------------------------------------------------------------- 1. build
banner "1. build (make)"
if make; then record PASS "build (make)"; else record FAIL "build (make)"; fi

# ---------------------------------------------------------------------------------------- 2. tests
banner "2. all tests (make test)"
if [ -x build/sefs ] && make test; then record PASS "make test (C suites, CLI, ml if .venv)"
else record FAIL "make test (C suites, CLI, ml if .venv)"; fi

# ---------------------------------------------------------------------------------------- 3. valgrind
banner "3. memory check (make valgrind)"
if [ "$VALGRIND" = 0 ]; then
  echo "skipped (--no-valgrind)"; record SKIP "make valgrind (--no-valgrind)"
elif ! command -v valgrind > /dev/null; then
  echo "valgrind is not installed: sudo apt install valgrind, or use --no-valgrind"
  record FAIL "make valgrind (valgrind not installed)"
elif make valgrind; then record PASS "make valgrind"
else record FAIL "make valgrind"; fi

# ---------------------------------------------------------------------------------------- 4. CLI demo
banner "4. live CLI demo (temporary store)"
SEFS="$PWD/build/sefs"
export SEFS_STORE="$WORK/store"
# random demo password, 4 fixed + 12 hex characters: valid for the brief's password rules
SEFS_PASSWORD="Demo#$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
export SEFS_PASSWORD
DEMO_USER=demouser1
DEMO_OK=1

# demo STEP-NAME EXPECTED-EXIT-CODE command...   (prints the command and its output)
demo() {
  local name=$1 want=$2; shift 2
  printf '\n-- %s\n$ sefs %s\n' "$name" "$*"
  "$SEFS" "$@"; local rc=$?
  if [ "$rc" = "$want" ]; then echo "   [ok: exit $rc as expected]"
  else echo "   [UNEXPECTED: exit $rc, wanted $want]"; DEMO_OK=0; fi
}
chunks() { find "$SEFS_STORE" -maxdepth 1 -type f -size 1065c ! -name '*.*' | sort; }

if [ ! -x "$SEFS" ]; then
  echo "build/sefs missing: build failed"; DEMO_OK=0
else
  demo "create the store and its master key"  0 keygen
  demo "register a user (password from SEFS_PASSWORD)" 0 register $DEMO_USER
  # a second file, so the health check can show one good and one bad file
  demo "create notes.txt"                      0 create $DEMO_USER notes.txt
  printf '\n$ echo "short note" | sefs write %s notes.txt 0 -\n' $DEMO_USER
  echo "short note" | "$SEFS" write $DEMO_USER notes.txt 0 - || DEMO_OK=0
  printf '\n-- a wrong password is refused (also given through SEFS_PASSWORD)\n'
  printf '$ SEFS_PASSWORD=<wrong> sefs check %s notes.txt\n' $DEMO_USER
  SEFS_PASSWORD="Wrong#$SEFS_PASSWORD" "$SEFS" check $DEMO_USER notes.txt; rc=$?
  [ $rc = 1 ] && echo "   [ok: exit 1 as expected]" || { echo "   [UNEXPECTED: exit $rc]"; DEMO_OK=0; }
  before=$(chunks)

  demo "create report.txt (empty: 0 chunks)"   0 create $DEMO_USER report.txt
  # 2500 bytes: 1024 'A' + 1024 'B' + 452 'C' -> 3 chunks of at most 1024 bytes
  printf '\n$ <2500 bytes: 1024 A, 1024 B, 452 C> | sefs write %s report.txt 0 -\n' $DEMO_USER
  { head -c 1024 /dev/zero | tr '\0' A; head -c 1024 /dev/zero | tr '\0' B
    head -c 452 /dev/zero | tr '\0' C; } | "$SEFS" write $DEMO_USER report.txt 0 - || DEMO_OK=0
  new_chunks=$(comm -13 <(echo "$before") <(chunks))
  echo "   chunk files of report.txt: $(echo "$new_chunks" | grep -c .) (each 1065 bytes on disk)"
  [ "$(echo "$new_chunks" | grep -c .)" = 3 ] || { echo "   [UNEXPECTED: wanted 3 chunks]"; DEMO_OK=0; }

  printf '\n-- read 20 bytes across the chunk 1 / chunk 2 border (positions 1014-1033)\n'
  printf '$ sefs read %s report.txt 1014 20\n' $DEMO_USER
  out=$("$SEFS" read $DEMO_USER report.txt 1014 20); echo "$out"
  [ "$out" = "AAAAAAAAAABBBBBBBBBB" ] && echo "   [ok: 10 A then 10 B]" \
    || { echo "   [UNEXPECTED read result]"; DEMO_OK=0; }

  demo "insert text in the middle (position 1024): following content shifts" \
       0 write $DEMO_USER report.txt 1024 "<<MIDDLE>>"
  printf '$ sefs read %s report.txt 1019 20\n' $DEMO_USER
  out=$("$SEFS" read $DEMO_USER report.txt 1019 20); echo "$out"
  [ "$out" = "AAAAA<<MIDDLE>>BBBBB" ] && echo "   [ok: insert shifted the B's]" \
    || { echo "   [UNEXPECTED read result]"; DEMO_OK=0; }

  printf '\n-- file size\n$ sefs size %s report.txt\n' $DEMO_USER
  out=$("$SEFS" size $DEMO_USER report.txt); echo "$out"
  [ "$out" = 2510 ] && echo "   [ok: 2500 + 10]" || { echo "   [UNEXPECTED size]"; DEMO_OK=0; }

  demo "integrity check (HMAC of every chunk, meta digest)" 0 check $DEMO_USER report.txt
  demo "health check of the whole store"       0 health

  victim=$(echo "$new_chunks" | sed -n 2p)
  printf '\n-- TAMPER: flip one bit of byte 500 of a report.txt chunk file (%s)\n' "$(basename "$victim")"
  b=$(od -An -tu1 -j500 -N1 "$victim" | tr -d ' ')
  printf "\\x$(printf %02x $((b ^ 1)))" | dd of="$victim" bs=1 seek=500 conv=notrunc status=none
  demo "integrity check now FAILS (exit 1 expected)" 1 check $DEMO_USER report.txt
  demo "reading the whole file (touches the bad chunk) is refused (exit 1 expected)" \
       1 read $DEMO_USER report.txt 0 2510
  demo "health check of the whole store now FAILS (exit 1 expected)" 1 health
  demo "the untouched file is still fine"      0 check $DEMO_USER notes.txt
fi
if [ "$DEMO_OK" = 1 ]; then record PASS "CLI demo (register, write, chunks, tamper detected)"
else record FAIL "CLI demo (register, write, chunks, tamper detected)"; fi
unset SEFS_PASSWORD SEFS_STORE

# ---------------------------------------------------------------------------------------- 5. Part B
banner "5. Part B --small (output in a temporary directory)"
if [ ! -x .venv/bin/python ]; then
  echo "skipped: no .venv (run: make ml-setup)"; record SKIP "Part B --small (no .venv: make ml-setup)"
elif bash ml/run_part_b.sh --small --out "$WORK/partb" && [ -s "$WORK/partb/results/RESULTS.md" ]; then
  sed -n '/^## Research question/,/^## Data/p' "$WORK/partb/results/RESULTS.md" | sed '$d'
  record PASS "Part B --small (simulate, features, models, report)"
else record FAIL "Part B --small (simulate, features, models, report)"; fi

# ---------------------------------------------------------------------------------------- summary
banner "SUMMARY"
for s in "${STEPS[@]}"; do printf '  %-5s %s\n' "${s%%|*}" "${s#*|}"; done
if [ "$FAILED" = 0 ]; then echo "  RESULT: ALL PASSED"; exit 0
else echo "  RESULT: FAILED"; exit 1; fi
