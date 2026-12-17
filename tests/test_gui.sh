#!/usr/bin/env bash
# test_gui.sh - smoke test of the optional demo GUI (gui/app.py).
# Starts the server on a free port, calls every endpoint once with curl, checks the answers, stops it.
# The test password goes to curl on stdin (--data-binary @-), never on a command line.
set -u
cd "$(dirname "$0")/.."
PASS=0; FAIL=0
check() {   # check "description" command...
  if "${@:2}" > /dev/null 2>&1; then PASS=$((PASS + 1)); echo "  PASS  $1"
  else FAIL=$((FAIL + 1)); echo "  FAIL  $1"; fi
}
command -v curl > /dev/null || { echo "test_gui: curl is not installed (sudo apt install curl)"; exit 1; }
[ -x build/sefs ] || { echo "test_gui: build/sefs missing (run make)"; exit 1; }

WORK=$(mktemp -d)
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
BASE="http://127.0.0.1:$PORT"
PW="GuiTest#$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
python3 gui/app.py --port "$PORT" > "$WORK/server.log" 2>&1 &
SRV=$!
cleanup() { kill "$SRV" 2> /dev/null; wait "$SRV" 2> /dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

for _ in $(seq 50); do curl -s -o /dev/null "$BASE/" && break; sleep 0.1; done
STORE=$(sed -n 's/.*(demo store \(.*\), deleted on exit.*/\1/p' "$WORK/server.log")

R=""
post() {    # post ACTION JSON-without-password ; adds user and password; answer in $R
  R=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d.setdefault("user","guiuser1")
d["password"]=sys.stdin.readline().rstrip("\n"); print(json.dumps(d))' "$2" <<< "$PW" |
      curl -s -X POST -H 'Content-Type: application/json' --data-binary @- "$BASE/api/$1")
}
get() { R=$(curl -s "$BASE$1"); }
jq_() { python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(eval(sys.argv[2]))' "$R" "$1"; }
is() { [ "$(jq_ "$1")" = "$2" ]; }

echo "== GET pages"
get /;                    check "GET / serves the page"            grep -q "SEFS Group 4" <<< "$R"
check "page uses no external URL (no CDN)" bash -c "! grep -qE '(src|href)=\"(https?:)?//' gui/index.html"

echo "== actions"
R=$(curl -s -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/api/keygen")
check "keygen"                        is "d['ok']" True
post register '{}';       check "register"                          is "d['ok']" True
check "command shows the password hidden" is "'SEFS_PASSWORD=(hidden)' in d['command']" True
post create '{"file":"report.txt"}'; check "create"                is "d['ok']" True
TEXT=$(python3 -c 'print("A"*1024+"B"*1024+"C"*452, end="")')
post write "{\"file\":\"report.txt\",\"pos\":0,\"text\":\"$TEXT\"}"
check "write 2500 bytes"              is "d['ok']" True
post read '{"file":"report.txt","pos":1014,"len":20}'
check "read across the chunk border"  is "d['stdout']" AAAAAAAAAABBBBBBBBBB
post size '{"file":"report.txt"}';  check "size = 2500"             is "d['stdout'].strip()" 2500
post check '{"file":"report.txt"}'; check "integrity check passes"  is "d['ok']" True
R=$(curl -s -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/api/health")
check "health check passes"           is "d['ok']" True
R=$(python3 -c 'import json,sys; print(json.dumps({"user":"guiuser1","file":"report.txt","password":sys.stdin.readline().strip()}))' <<< "Wrong$PW" |
    curl -s -X POST -H 'Content-Type: application/json' --data-binary @- "$BASE/api/size")
check "wrong password refused"        is "d['ok']" False

echo "== store view"
get /api/store
check "store view: 3 chunks attributed to report.txt" is "len(d['chains']['report.txt'])" 3
check "store view: every chunk file is 1065 bytes" is "all(f['size']==1065 for f in d['files'] if f['kind']=='chunk')" True
check "store view: last check is green"  is "d['last_check']['ok']" True
CHUNK=$(jq_ "d['chains']['report.txt'][1]")
get "/api/chunk?name=$CHUNK"; check "chunk hex: first 64 bytes"   is "len(d['hex'])" 128
get "/api/chunk?name=../passwd"; check "chunk hex: other paths refused" is "'error' in d" True

echo "== tamper"
R=$(curl -s -X POST -H 'Content-Type: application/json' -d "{\"chunk\":\"$CHUNK\"}" "$BASE/api/tamper")
check "tamper a chunk"                is "d['ok']" True
post check '{"file":"report.txt"}'; check "integrity check now fails" is "d['ok']" False
R=$(curl -s -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/api/health")
check "health check now fails"        is "d['ok']" False
get /api/store
check "store view: last check is red"  is "d['last_check']['ok']" False
check "store view: last health is red" is "d['last_health']['ok']" False
post delete '{"file":"report.txt"}'; check "delete file (removes its chunks)" is "d['ok']" True
get /api/store;           check "no chunk files left"               is "len([f for f in d['files'] if f['kind']=='chunk'])" 0

echo "== Part B results"
get /api/results
check "results: metrics rows"         is "len(d['rows']) > 0" True
check "results: 4 PNG charts"         is "len(d['pngs'])" 4
check "PNG served as image/png" bash -c "curl -s -D - -o /dev/null '$BASE/results/f1_bars.png' | grep -qi 'content-type: image/png'"
check "other files not served" bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' '$BASE/results/../RESULTS.md')\" = 404 ]"

echo "== request guards"
check "POST without JSON type refused" bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -d '{}' '$BASE/api/health')\" = 403 ]"
check "foreign Host header refused"    bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' '$BASE/api/store')\" = 403 ]"
check "unknown action -> 404" bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' '$BASE/api/nope')\" = 404 ]"

echo "== password never stored or logged"
# shell functions, so the password never becomes an argument of any process (grep reads it via -f)
pw_not_in_file() { ! grep -qaF -f <(printf '%s\n' "$PW") "$1"; }
pw_not_in_dir()  { ! grep -rqaF -f <(printf '%s\n' "$PW") "$1"; }
pw_not_in_argv() { ps -eo args > "$WORK/ps.txt"; pw_not_in_file "$WORK/ps.txt"; }
check "password not in the server log"   pw_not_in_file "$WORK/server.log"
check "password not in the demo store"   pw_not_in_dir "$STORE"
check "password not in any process argv" pw_not_in_argv

echo "== stop"
kill "$SRV"; wait "$SRV" 2> /dev/null
check "demo store deleted on stop"   bash -c "[ -n '$STORE' ] && [ ! -e '$STORE' ]"
echo "test_gui: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
