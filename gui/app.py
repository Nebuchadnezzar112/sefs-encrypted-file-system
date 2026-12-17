#!/usr/bin/env python3
"""
SEFS Group 4 - optional demo GUI (Python standard library only).

    python3 gui/app.py                 serve http://localhost:8080
    python3 gui/app.py --port 8090     another port

Every action runs the existing build/sefs CLI with subprocess:
  * SEFS_STORE points at a temporary demo store, created at start and deleted at exit;
  * the password typed in the page is passed ONLY in the SEFS_PASSWORD environment variable of that
    one subprocess, never on a command line, and it is never stored or logged by this program.

No SEFS file is decrypted here. There is no read-only `sefs` subcommand that prints a file's chunk chain
(the chain is in the encrypted meta file), so the store view shows the chunk files on disk and their
sizes, and attributes new chunk files to the SEFS file that the GUI was writing when they appeared.
"""
import argparse
import csv
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEFS = os.path.join(ROOT, "build", "sefs")
PAGE = os.path.join(ROOT, "gui", "index.html")
RESULTS = os.path.join(ROOT, "ml", "results")
CHUNK_FILE_LEN = 1065              # docs/FORMAT.md section 7
TAMPER_OFFSET = 500                # inside the ciphertext (which starts at byte 41)
RESULT_PNGS = ("f1_bars.png", "pr_curves.png", "scenario_recall_heatmap.png", "ablation.png")

LOCK = threading.Lock()            # one sefs call at a time: the store is read-modify-write
STATE = {"store": None, "owner": {}, "order": [], "last_check": None, "last_health": None}


# --------------------------------------------------------------------------------------- store helpers

def store_dir():
    return STATE["store"]


def chunk_files():
    """Names of chunk files: no extension and exactly one chunk file long (docs/FORMAT.md sections 1, 7)."""
    d = store_dir()
    if not os.path.isdir(d):
        return set()
    return {n for n in os.listdir(d) if "." not in n and n not in ("passwd", "sefs.list")
            and os.path.isfile(os.path.join(d, n)) and os.path.getsize(os.path.join(d, n)) == CHUNK_FILE_LEN}


def track(before, filename):
    """Attributes chunk files that appeared during an operation on `filename`; forgets vanished ones."""
    after = chunk_files()
    for name in sorted(after - before):
        STATE["owner"][name] = filename
        STATE["order"].append(name)
    STATE["order"] = [n for n in STATE["order"] if n in after]
    STATE["owner"] = {n: f for n, f in STATE["owner"].items() if n in after}


def new_store():
    d = store_dir()
    if os.path.isdir(d):
        shutil.rmtree(d)
    STATE.update(owner={}, order=[], last_check=None, last_health=None)


# --------------------------------------------------------------------------------------- running sefs

def run_sefs(args, password=None, stdin_text=None):
    """Runs build/sefs. The password goes only into the child's environment."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("SEFS_")}
    env["SEFS_STORE"] = store_dir()
    shown = "SEFS_STORE=%s " % store_dir()
    if password is not None:
        env["SEFS_PASSWORD"] = password
        shown += "SEFS_PASSWORD=(hidden) "
    shown += "build/sefs " + " ".join(_quote(a) for a in args)
    if stdin_text is not None:
        shown = "printf %%s <%d bytes of text> | %s" % (len(stdin_text.encode()), shown)
    try:
        p = subprocess.run([SEFS] + args, env=env, capture_output=True, timeout=60,
                           input=(stdin_text or "").encode(), cwd=ROOT)
        rc, out, err = p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        rc, out, err = 1, "", "could not run build/sefs (%s)" % e.__class__.__name__
    return {"ok": rc == 0, "rc": rc, "command": shown, "stdout": out, "stderr": err.strip()}


def _quote(a):
    return a if a and all(c.isalnum() or c in "._-/" for c in a) else "'%s'" % a.replace("'", "'\\''")


def field(body, name, kind=str):
    v = body.get(name, "")
    if kind is int:
        try:
            return str(int(v))
        except (TypeError, ValueError):
            raise ValueError("%s must be a whole number" % name)
    if not isinstance(v, str) or v == "":
        raise ValueError("%s is required" % name)
    return v


# --------------------------------------------------------------------------------------- actions (POST)

def act(action, body):
    user = lambda: field(body, "user")
    pw = lambda: field(body, "password")
    fname = lambda: field(body, "file")
    if action == "keygen":
        new_store()
        return run_sefs(["keygen"])
    if action == "register":
        return run_sefs(["register", user()], pw())
    if action == "create":
        f = fname(); before = chunk_files()
        r = run_sefs(["create", user(), f], pw()); track(before, f); return r
    if action == "write":
        f = fname(); before = chunk_files()
        text = body.get("text", "")
        if not isinstance(text, str) or text == "":
            raise ValueError("text is required")
        r = run_sefs(["write", user(), f, field(body, "pos", int), "-"], pw(), stdin_text=text)
        track(before, f); return r
    if action == "read":
        return run_sefs(["read", user(), fname(), field(body, "pos", int), field(body, "len", int)], pw())
    if action == "size":
        return run_sefs(["size", user(), fname()], pw())
    if action == "delete":
        f = fname(); before = chunk_files()
        r = run_sefs(["delete", user(), f], pw()); track(before, f); return r
    if action == "check":
        f = fname(); r = run_sefs(["check", user(), f], pw())
        STATE["last_check"] = dict(ok=r["ok"], file=f, command=r["command"], message=r["stdout"] or r["stderr"])
        return r
    if action == "health":
        r = run_sefs(["health"])
        STATE["last_health"] = dict(ok=r["ok"], command=r["command"], message=r["stdout"] or r["stderr"])
        return r
    if action == "tamper":
        return tamper(body.get("chunk") or "")
    raise KeyError(action)


def tamper(name):
    """Inverts 8 bytes of one chunk file in place (always a real change), like an attacker on the disk."""
    chunks = chunk_files()
    if name == "":
        name = next((n for n in reversed(STATE["order"]) if n in chunks), None) or min(chunks, default="")
    if name not in chunks:
        return {"ok": False, "rc": 1, "command": "(tamper)", "stdout": "",
                "stderr": "no such chunk file in the demo store"}
    path = os.path.join(store_dir(), name)
    with open(path, "r+b") as fh:
        fh.seek(TAMPER_OFFSET)
        b = fh.read(8)
        fh.seek(TAMPER_OFFSET)
        fh.write(bytes(x ^ 0xFF for x in b))
    return {"ok": True, "rc": 0, "stdout": "inverted bytes %d-%d of chunk %s (%s)" % (
        TAMPER_OFFSET, TAMPER_OFFSET + 7, name, STATE["owner"].get(name, "file unknown")),
        "stderr": "", "command": "python: open('%s', 'r+b'); invert 8 bytes at offset %d" % (name, TAMPER_OFFSET)}


# --------------------------------------------------------------------------------------- views (GET)

def store_view():
    d = store_dir()
    files = []
    if os.path.isdir(d):
        for n in sorted(os.listdir(d)):
            p = os.path.join(d, n)
            if os.path.isfile(p):
                kind = ("chunk" if n in chunk_files() else "meta" if n.endswith(".meta") else
                        "temp" if ".tmp" in n else n)
                files.append(dict(name=n, size=os.path.getsize(p), kind=kind, owner=STATE["owner"].get(n)))
    by_file = {}
    for n in STATE["order"]:
        by_file.setdefault(STATE["owner"][n], []).append(n)
    metas = sorted(f["name"][:-5] for f in files if f["kind"] == "meta")
    return dict(store=d, exists=os.path.isdir(d), files=files, sefs_files=metas,
                chains={f: by_file.get(f, []) for f in metas},
                unattributed=sorted(c for c in chunk_files() if c not in STATE["owner"]),
                last_check=STATE["last_check"], last_health=STATE["last_health"])


def chunk_hex(name):
    if name not in chunk_files():
        raise ValueError("no such chunk file")
    with open(os.path.join(store_dir(), name), "rb") as fh:
        b = fh.read(64)
    return dict(name=name, size=os.path.getsize(os.path.join(store_dir(), name)), hex=b.hex())


def results_table():
    path = os.path.join(RESULTS, "metrics.csv")
    if not os.path.exists(path):
        return dict(rows=[], pngs=[])
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh))
    keep = ("model", "kind", "precision_mean", "recall_mean", "f1_mean", "f1_std", "pr_auc_mean",
            "false_alarms_per_1000_mean", "val_f1_mean")
    return dict(rows=[{k: r.get(k, "") for k in keep} for r in rows],
                pngs=[p for p in RESULT_PNGS if os.path.exists(os.path.join(RESULTS, p))])


# --------------------------------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "SEFSDemo/1.0"

    def log_message(self, fmt, *args):   # request line only (no bodies, so never a password)
        sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

    def _local_host(self):
        # DNS-rebinding guard: only answer requests addressed to this machine
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        return host in ("localhost", "127.0.0.1", "[::1]")

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._local_host():
            return self._send(403, {"error": "local requests only"})
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/":
                with open(PAGE, "rb") as fh:
                    return self._send(200, fh.read(), "text/html; charset=utf-8")
            if u.path == "/api/store":
                with LOCK:
                    return self._send(200, store_view())
            if u.path == "/api/chunk":
                with LOCK:
                    return self._send(200, chunk_hex(q.get("name", [""])[0]))
            if u.path == "/api/results":
                return self._send(200, results_table())
            if u.path.startswith("/results/") and u.path[9:] in RESULT_PNGS:
                with open(os.path.join(RESULTS, u.path[9:]), "rb") as fh:
                    return self._send(200, fh.read(), "image/png")
            return self._send(404, {"error": "not found"})
        except (ValueError, OSError) as e:
            return self._send(400, {"error": str(e)})

    def do_POST(self):
        # JSON only: a plain cross-site form cannot send application/json without a CORS preflight
        if not self._local_host() or not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._send(403, {"error": "local JSON requests only"})
        u = urlparse(self.path)
        if not u.path.startswith("/api/"):
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 1 << 20:
                return self._send(413, {"error": "request too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("JSON object expected")
            with LOCK:
                result = act(u.path[5:], body)
            body.clear()                   # drop our reference to the password at once
            return self._send(200, result)
        except KeyError:
            return self._send(404, {"error": "unknown action"})
        except (ValueError, json.JSONDecodeError) as e:
            return self._send(400, {"ok": False, "error": str(e), "stderr": str(e), "command": "(not run)"})


def main():
    ap = argparse.ArgumentParser(description="SEFS Group 4 demo GUI")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1 (reachable from Windows under WSL)")
    a = ap.parse_args()
    if not os.access(SEFS, os.X_OK):
        sys.exit("build/sefs not found: run make first")
    tmp = tempfile.mkdtemp(prefix="sefs-gui-")
    STATE["store"] = os.path.join(tmp, "store")
    try:
        srv = ThreadingHTTPServer((a.host, a.port), Handler)
    except OSError as e:
        shutil.rmtree(tmp, ignore_errors=True)
        sys.exit("cannot listen on %s:%d (%s)" % (a.host, a.port, e.strerror))
    print("SEFS demo GUI: http://localhost:%d   (demo store %s, deleted on exit; Ctrl+C to stop)"
          % (a.port, STATE["store"]), flush=True)
    def stop(signum, frame):           # SIGTERM (e.g. kill from the smoke test): clean up as for Ctrl+C
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)
        print("stopped; demo store deleted", flush=True)


if __name__ == "__main__":
    main()
