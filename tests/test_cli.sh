#!/usr/bin/env bash
# test_cli.sh - tests for the sefs command-line tool and the interoperability scripts.
# Run by "make test". With SEFS_TEST_VALGRIND=1 ("make valgrind") every sefs call runs under
# valgrind; a memory error gives exit code 99, which is never the code a test expects.
set -u
export LC_ALL=C

ROOT=$(cd "$(dirname "$0")/.." && pwd)
REAL=$ROOT/build/sefs
INTEROP=$ROOT/tests/interop
[ -x "$REAL" ] || { echo "SETUP FAILED: build/sefs not found"; exit 2; }
WORK=$(mktemp -d /tmp/sefs_test_cli_XXXXXX) || exit 2
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 2

export SEFS_BIN=$REAL
if [ "${SEFS_TEST_VALGRIND:-0}" = 1 ]; then
    SEFS_BIN=$WORK/sefs-valgrind
    cat > "$SEFS_BIN" <<END
#!/bin/sh
exec valgrind -q --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all \\
     --error-exitcode=99 "$REAL" "\$@"
END
    chmod +x "$SEFS_BIN"
fi

passed=0; failed=0
ok()  { passed=$((passed + 1)); echo "  PASS  $1"; }
bad() { failed=$((failed + 1)); echo "  FAIL  $1"; }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

ALICE=alice01; APASS='Alice#Pass12'
BOB=bobby01;   BPASS='Bobby#Pass12'
NEWPASS='Fresh#Pass34'; WRONG='Wrong#Pass99'
export SEFS_STORE=$WORK/st
unset SEFS_PASSWORD SEFS_NEW_PASSWORD

: > all_output                                   # everything sefs printed, for the leak test
# as <password> <args...>: runs sefs; leaves stdout in ./out, stderr in ./err, exit code in $rc
as() {
    local pw=$1; shift
    SEFS_PASSWORD=$pw "$SEFS_BIN" "$@" > out 2> err; rc=$?
    cat out err >> all_output
}
good() {   # name password args...
    local name=$1; shift; as "$@"
    if [ $rc -eq 0 ] && [ ! -s err ]; then ok "$name"; else bad "$name (exit $rc: $(cat err))"; fi
}
refused() {   # same, but expects exit code 1, exactly one line on stderr and nothing on stdout
    local name=$1; shift; as "$@"
    if [ $rc -eq 1 ] && [ ! -s out ] && [ "$(wc -l < err)" -eq 1 ]; then ok "$name"
    else bad "$name (exit $rc: $(cat out err))"; fi
}
out_is() { printf '%s' "$2" | cmp -s - out && ok "$1" || bad "$1 (got: $(head -c 80 out))"; }
flip() {   # file offset: changes one byte to a different value
    local b; b=$(od -An -tu1 -j "$2" -N 1 "$1" | tr -d ' ')
    printf "\\x$(printf %02x $((b ^ 1)))" | dd of="$1" bs=1 seek="$2" conv=notrunc status=none
}

echo "[store, users]"
refused "register before keygen: no store" "$APASS" register $ALICE
refused "health without a store"           x health
good    "keygen"                           x keygen
check   "master.key has 32 bytes"          [ "$(stat -c %s st/master.key)" = 32 ]
cp st/master.key mk
refused "second keygen refuses"            x keygen
check   "master.key unchanged"             cmp -s mk st/master.key
good    "health of an empty store"         x health
good    "register alice"                   "$APASS" register $ALICE
good    "register bob"                     "$BPASS" register $BOB
refused "register duplicate"               "$APASS" register $ALICE
refused "register bad user name"           "$APASS" register 'al:ce01'
refused "register short password"          'Short#1' register carol01
refused "register over-long password"      "$(printf 'a%.0s' {1..300})" register carol01
refused "register with empty password"     '' register carol01

echo "[files]"
seq 1 1000 | head -c 3000 > doc.txt
good    "import"                           "$APASS" import $ALICE doc.txt
good    "size"                             "$APASS" size $ALICE doc.txt
out_is  "size is 3000"                     $'3000\n'
good    "check"                            "$APASS" check $ALICE doc.txt
good    "export"                           "$APASS" export $ALICE doc.txt doc.out
check   "export equals the original"       cmp -s doc.txt doc.out
good    "read across a chunk border"       "$APASS" read $ALICE doc.txt 1000 100
tail -c +1001 doc.txt | head -c 100 > expected
check   "read returns the right bytes"     cmp -s out expected
good    "read past the end is shortened"   "$APASS" read $ALICE doc.txt 2990 2147483647
tail -c 10 doc.txt > expected
check   "shortened read is right"          cmp -s out expected
refused "read beyond the end"              "$APASS" read $ALICE doc.txt 3001 1
good    "create"                           "$APASS" create $ALICE note.txt
refused "create duplicate"                 "$APASS" create $ALICE note.txt
good    "write"                            "$APASS" write $ALICE note.txt 0 'Hello world'
good    "write in the middle"              "$APASS" write $ALICE note.txt 5 ' big'
printf ' from stdin\n-end' > input
good    "write from stdin"                 "$APASS" write $ALICE note.txt 15 - < input
good    "read all"                         "$APASS" read $ALICE note.txt 0 100
out_is  "written text is right"            $'Hello big world from stdin\n-end'
refused "write beyond the end"             "$APASS" write $ALICE note.txt 32 x
good    "create second file"               "$APASS" create $ALICE gone.txt
good    "delete"                           "$APASS" delete $ALICE gone.txt
refused "deleted file is gone"             "$APASS" size $ALICE gone.txt
good    "health"                           x health
good    "help"                             x help

echo "[binary content and output errors]"
printf 'ab\0cd' > bin.dat
good    "import binary"                    "$APASS" import $ALICE bin.dat
good    "export binary"                    "$APASS" export $ALICE bin.dat bin.out
check   "binary round trip"                cmp -s bin.dat bin.out
refused "read never cuts binary silently"  "$APASS" read $ALICE bin.dat 0 5
refused "write refuses binary stdin"       "$APASS" write $ALICE note.txt 0 - < bin.dat
SEFS_PASSWORD=$APASS "$SEFS_BIN" read $ALICE doc.txt 0 10 > /dev/full 2> err; rc=$?
check   "full output device is an error"   [ $rc -eq 1 ]

echo "[wrong password, non-owner, missing files]"
for c in "size $ALICE doc.txt" "check $ALICE doc.txt" "read $ALICE doc.txt 0 5" \
         "write $ALICE doc.txt 0 x" "export $ALICE doc.txt no.out" "import $ALICE doc.txt" \
         "create $ALICE new.txt" "delete $ALICE doc.txt" "deluser $ALICE"; do
    # $c is split into words on purpose
    refused "wrong password: ${c%% *}"     "$WRONG" $c
    cp err err.wrong
    refused "unknown user: ${c%% *}"       "$WRONG" ${c/$ALICE/nobody99}
    check   "same message: ${c%% *}"       cmp -s err err.wrong
done
for c in "size $BOB doc.txt" "check $BOB doc.txt" "read $BOB doc.txt 0 5" \
         "write $BOB doc.txt 0 x" "export $BOB doc.txt no.out" "import $BOB doc.txt" \
         "create $BOB doc.txt" "delete $BOB doc.txt"; do
    refused "non-owner: ${c%% *}"          "$BPASS" $c
done
refused "non-owner read, message"          "$BPASS" read $BOB doc.txt 0 5; cp err err.other
refused "missing file read"                "$APASS" read $ALICE nofile 0 5
check   "missing and foreign look alike"   cmp -s err err.other
refused "missing file: export"             "$APASS" export $ALICE nofile no.out
refused "missing file: delete"             "$APASS" delete $ALICE nofile
refused "missing local file: import"       "$APASS" import $ALICE nofile
refused "file name with a directory"       "$APASS" import $ALICE ../doc.txt
refused "export into the store"            "$APASS" export $ALICE doc.txt st/plain
check   "no output file was left"          [ ! -e no.out ]
good    "doc.txt is untouched"             "$APASS" export $ALICE doc.txt doc.out
check   "doc.txt content is untouched"     cmp -s doc.txt doc.out

echo "[bad numbers and usage]"
for n in '' -1 +1 ' 1' '1 ' 1x 0x10 1.5 abc 2147483648 99999999999999999999999; do
    refused "read position '$n'"           "$APASS" read $ALICE doc.txt "$n" 1
    refused "read length '$n'"             "$APASS" read $ALICE doc.txt 0 "$n"
    refused "write position '$n'"          "$APASS" write $ALICE doc.txt "$n" x
done
refused "no command"                       x
refused "unknown command"                  x "$WRONG"
refused "password as extra argument"       x size $ALICE doc.txt "$WRONG"
refused "too few arguments"                x read $ALICE doc.txt 0

echo "[password change]"
export SEFS_NEW_PASSWORD=$NEWPASS
refused "passwd with wrong old password"   "$WRONG" passwd $BOB
cp err err.wrong
refused "passwd for unknown user"          "$WRONG" passwd nobody99
check   "same message: passwd"             cmp -s err err.wrong
good    "passwd"                           "$BPASS" passwd $BOB
SEFS_NEW_PASSWORD=short
refused "passwd with invalid new password" "$NEWPASS" passwd $BOB
unset SEFS_NEW_PASSWORD
refused "old password no longer works"     "$BPASS" create $BOB bob.txt
good    "new password works"               "$NEWPASS" create $BOB bob.txt

echo "[password prompt]"
setsid -w "$SEFS_BIN" write $ALICE note.txt 0 - < input > out 2> err; rc=$?
cat out err >> all_output
check   "no terminal: refuses, no hang"    [ $rc -eq 1 ]
if command -v python3 > /dev/null; then
    cat > prompt.py <<'END'
# Runs argv[2:] on a new terminal and types the passwords in argv[1] (comma separated),
# each one only after the program has turned echo off. Prints all terminal output.
import os, pty, select, sys, termios, time
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
seen = b""
def drain(wait):
    global seen
    while select.select([fd], [], [], wait)[0]:
        try:
            data = os.read(fd, 4096)
        except OSError:
            return False
        if not data:
            return False
        seen += data
    return True
end = time.time() + 60
prompts = 0
for pw in sys.argv[1].split(","):
    prompts += 1
    while time.time() < end:
        drain(0.05)
        if seen.lower().count(b"password: ") >= prompts and \
           not termios.tcgetattr(fd)[3] & termios.ECHO:
            break
    else:
        sys.exit("the prompt with echo off never came")
    os.write(fd, pw.encode() + b"\n")
while time.time() < end and drain(0.2):
    pass
sys.stdout.buffer.write(seen)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
END
    python3 prompt.py "$APASS" "$SEFS_BIN" size $ALICE doc.txt > out 2> err; rc=$?
    cat out err >> all_output
    check "prompt: right password"         [ $rc -eq 0 ]
    check "prompt: size printed"           grep -q 3000 out
    python3 prompt.py "$WRONG" "$SEFS_BIN" size $ALICE doc.txt > out 2> err; rc=$?
    cat out err >> all_output
    check "prompt: wrong password"         [ $rc -eq 1 ]
    python3 prompt.py "$NEWPASS,$BPASS" "$SEFS_BIN" passwd $BOB > out 2> err; rc=$?
    cat out err >> all_output
    check "prompt: passwd asks twice"      [ $rc -eq 0 ]
    good  "prompt: new password works"     "$BPASS" size $BOB bob.txt
else
    echo "  SKIP  prompt tests (python3 not found)"
fi

echo "[no password leaks]"
check "sefs output was recorded"           [ -s all_output ]
for p in "$APASS" "$BPASS" "$NEWPASS" "$WRONG"; do
    check "password not in any output"     [ "$(grep -cF -e "$p" all_output)" = 0 ]
    check "password not in the store"      [ -z "$(grep -rlaF -e "$p" st)" ]
done

echo "[damage and deluser]"
good    "deluser"                          "$BPASS" deluser $BOB
refused "deleted user cannot log in"       "$BPASS" size $BOB bob.txt
flip st/doc.txt.meta 20
refused "check sees a changed meta"        "$APASS" check $ALICE doc.txt
refused "health sees a changed meta"       x health

echo "[interoperability scripts]"
bash "$INTEROP/make_fixture.sh" "$WORK/fx" > out 2> err; rc=$?
check "make_fixture.sh succeeds"           [ $rc -eq 0 ]
mkdir unpacked && tar -C unpacked -xzf fx/group4_fixture.tar.gz
FX=unpacked/group4
verify() { bash "$INTEROP/verify_store.sh" "$1" "$2" > out 2> err; rc=$?; }
verify $FX/store $FX/manifest.txt
check "unpacked fixture verifies"          [ $rc -eq 0 ]
check "health and 5 files passed"          [ "$(grep -c ^PASS out)" = 6 ]
check "README lists every SHA256"          [ "$(grep -v '^#' $FX/manifest.txt | cut -d: -f4 |
                                              while read -r h; do grep -c "$h" $FX/README.md; done |
                                              grep -cx 1)" = 5 ]
check "fixture passwords not in its store" [ -z "$(grep -rlaF FixtureOnly $FX/store)" ]

cp -r $FX/store bad_chunk
chunk=$(find bad_chunk -type f -size 1065c ! -name '*.*' | head -n 1)
flip "$chunk" 500
verify bad_chunk $FX/manifest.txt
check "tampered chunk fails"               [ $rc -eq 1 ]
check "health and exactly 1 file failed"   [ "$(grep -c ^FAIL out)" = 2 ]
cp -r $FX/store bad_meta
flip bad_meta/three3000.txt.meta 10
verify bad_meta $FX/manifest.txt
check "tampered meta fails"                [ $rc -eq 1 ]
check "the tampered file is named"         grep -q '^FAIL  three3000.txt' out
sed '$s/[^:]*$/'"$(printf '0%.0s' {1..64})"'/' $FX/manifest.txt > bad_manifest
verify $FX/store bad_manifest
check "wrong SHA256 fails"                 grep -q 'three3000.txt (SHA256 differs)' out
check "only that file fails"               [ "$(grep -c ^FAIL out)" = 1 ]
echo '# nothing' > empty_manifest
verify $FX/store empty_manifest
check "empty manifest fails"               [ $rc -eq 1 ]

echo "test_cli: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
