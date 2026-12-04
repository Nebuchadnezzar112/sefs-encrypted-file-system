"""Part B simulator: drives the REAL build/sefs CLI to produce an event log with labelled attacks.

Two stages:
  1. PLAN (pure Python, seeded): every user's actions for 21 simulated days, benign behaviour by role,
     benign hard cases, and labelled attack episodes. Attack episodes are added until attack windows
     are about 3.5 % of active windows in each evaluation partition (fit, val, test).
  2. EXECUTE: worker processes run the plan through `build/sefs`. Each worker has its own store
     directory (sefs.list is read-modify-write, so stores are never shared between processes), all
     with a copy of the SAME master.key, so pseudonyms agree. Per call we set SEFS_STORE,
     SEFS_EVENT_LOG, SEFS_SIM_TIME and SEFS_PASSWORD in the environment: passwords never appear on
     the command line. Worker logs are merged and sorted by ts.

Outputs (in --data dir, default ml/data): events.csv (unlabelled, exactly the C log format),
labels.csv (user_pseudo,start,end,scenario), sim_summary.json. Only pseudonyms leave the simulator:
user names, passwords and file contents stay in memory and in the temporary stores, which are deleted
at the end (unless --keep-store).
"""
import argparse
import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import time
from collections import Counter, defaultdict
from multiprocessing import Pool

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEFS = os.path.join(ROOT, "build", "sefs")

SCENARIOS = ["ransomware", "exfiltration", "off_hours", "probing",
             "low_slow_ransomware", "low_slow_exfil"]
ROLES = ("clerk", "analyst", "admin")
ALNUM = string.ascii_letters + string.digits
PW_CHARS = ALNUM + "@#$%&*"
MAX_FILE = 12000          # a file that grows past this is archived (delete) and replaced (create)
TARGET_SHARE = 0.035      # attack windows / active windows per evaluation partition
WIN = 60

# Per role: working hours [start, end), sessions per weekday (lo, hi), ops per session (lo, hi),
# think time between ops in seconds (lo, hi), files owned (lo, hi), op mix.
ROLE_CFG = {
    "clerk": dict(hours=(8, 17), sessions=(6, 10), ops=(4, 12), gap=(8, 75), files=(15, 25),
                  mix={"read": .45, "write": .33, "size": .14, "check": .05, "export": .03}),
    "analyst": dict(hours=(9, 18), sessions=(4, 7), ops=(5, 14), gap=(10, 90), files=(18, 30),
                    mix={"read": .58, "write": .08, "size": .10, "check": .04, "export": .20}),
    "admin": dict(hours=(7, 19), sessions=(4, 7), ops=(3, 9), gap=(10, 80), files=(10, 18),
                  mix={"read": .22, "write": .10, "size": .20, "check": .30, "health": .06,
                       "create": .05, "delete": .03, "import": .04}),
}


# ============================================================================ planning
class UserState:
    """What the planner knows about one user's files (sizes are tracked exactly)."""

    def __init__(self, name, role, rng, n_files, small):
        self.name = name
        self.role = role
        self.files = {}
        for _ in range(n_files):
            self.files[self.new_name(rng)] = int(rng.integers(300, 4000 if not small else 2500))
        self.initial = dict(self.files)

    @staticmethod
    def new_name(rng):
        return "f" + "".join(rng.choice(list(ALNUM), 11))


def rand_text(rng, n):
    return "".join(rng.choice(list(ALNUM), int(n)))


class Planner:
    def __init__(self, users, roles, rng, n_days, scale, small):
        self.rng = rng
        self.n_days = n_days
        self.scale = scale
        self.small = small
        self.state = {}
        for u in users:
            lo, hi = ROLE_CFG[roles[u]]["files"]
            if small:
                lo, hi = max(6, lo // 2), max(8, hi // 2)
            self.state[u] = UserState(u, roles[u], rng, int(rng.integers(lo, hi + 1)), small)
        self.actions = defaultdict(list)    # user -> list of action dicts
        self.labels = []                    # (user, start, end, scenario)

    # ---------------------------------------------------------------- primitive actions
    def _add(self, u, ts, op, **kw):
        a = dict(ts=round(float(ts), 3), user=u, op=op, **kw)
        self.actions[u].append(a)
        return a

    def _pick_file(self, u):
        files = list(self.state[u].files)
        return files[int(self.rng.integers(len(files)))] if files else None

    def op_read(self, u, ts, f=None, full=False, tag=None):
        st = self.state[u]
        f = f or self._pick_file(u)
        if f is None:
            return
        size = st.files.get(f, 0)
        if full or size == 0:
            pos, ln = 0, max(size, 1)
        else:
            pos = int(self.rng.integers(0, size))
            ln = int(self.rng.integers(1, min(size - pos, 600) + 1))
        self._add(u, ts, "read", file=f, pos=pos, len=ln, tag=tag)

    def op_write(self, u, ts, f=None, pos=None, n=None, tag=None):
        st = self.state[u]
        f = f or self._pick_file(u)
        if f is None:
            return
        size = st.files.get(f, 0)
        if size + 50 > MAX_FILE and tag is None:     # benign archiving: replace a big file
            self.op_delete(u, ts, f)
            self.op_create(u, ts + 2.0)
            return
        if pos is None:
            r = self.rng.random()
            pos = size if r < .6 else (int(self.rng.integers(0, size + 1)) if r < .92 else 0)
        n = n or int(self.rng.integers(10, 200))
        self._add(u, ts, "write", file=f, pos=min(pos, size), text=rand_text(self.rng, n), tag=tag)
        if f in st.files:
            st.files[f] = size + n

    def op_simple(self, u, ts, op, f=None, tag=None):
        f = f or self._pick_file(u)
        if f is not None:
            self._add(u, ts, op, file=f, tag=tag)

    def op_create(self, u, ts):
        f = UserState.new_name(self.rng)
        self._add(u, ts, "create", file=f)
        self.state[u].files[f] = 0

    def op_delete(self, u, ts, f=None):
        st = self.state[u]
        if len(st.files) <= 4:
            return
        f = f or self._pick_file(u)
        self._add(u, ts, "delete", file=f)
        del st.files[f]

    def op_import(self, u, ts):
        f = UserState.new_name(self.rng)
        n = int(self.rng.integers(200, 3000))
        self._add(u, ts, "import", file=f, text=rand_text(self.rng, n))
        self.state[u].files[f] = n

    def do(self, u, ts, op, tag=None):
        if op == "read":
            self.op_read(u, ts, tag=tag)
        elif op == "write":
            self.op_write(u, ts, tag=tag)
        elif op in ("size", "check", "export"):
            self.op_simple(u, ts, op, tag=tag)
        elif op == "health":
            self._add(u, ts, "health")
        elif op == "create":
            self.op_create(u, ts)
        elif op == "delete":
            self.op_delete(u, ts)
        elif op == "import":
            self.op_import(u, ts)

    # ---------------------------------------------------------------- benign behaviour
    def session(self, u, start, n_ops, cfg, typo_p=0.03):
        rng = self.rng
        ops, probs = zip(*cfg["mix"].items())
        ts = start
        if rng.random() < typo_p:                    # benign hard case: mistyped password
            self._add(u, ts, "read", file=self._pick_file(u), pos=0, len=10, badpw=True)
            ts += rng.uniform(4, 15)
        for _ in range(n_ops):
            self.do(u, ts, ops[int(rng.choice(len(ops), p=np.array(probs) / sum(probs)))])
            ts += rng.uniform(*cfg["gap"])
        return ts

    def bulk_export(self, u, start, gap=(3, 12)):
        """Benign hard case: report export over many of the user's own files."""
        ts = start
        files = list(self.state[u].files)
        self.rng.shuffle(files)
        for f in files[: max(5, int(len(files) * self.rng.uniform(.5, .9)))]:
            if self.rng.random() < .5:
                self.op_simple(u, ts, "export", f=f)
            else:
                self.op_read(u, ts, f=f, full=True)
            ts += self.rng.uniform(*gap)

    def rewrite_session(self, u, start):
        """Benign hard case: a user who legitimately rewrites (writes at position 0) many files."""
        ts = start
        files = list(self.state[u].files)
        self.rng.shuffle(files)
        for f in files[: max(5, int(len(files) * self.rng.uniform(.4, .8)))]:
            self.op_read(u, ts, f=f, full=True)
            ts += self.rng.uniform(3, 10)
            self.op_write(u, ts, f=f, pos=0, n=int(self.rng.integers(50, 300)))
            ts += self.rng.uniform(5, 20)

    def plan_benign(self, u, rewriters):
        rng, st = self.rng, self.state[u]
        cfg = ROLE_CFG[st.role]
        for d in range(1, self.n_days + 1):
            day0 = common.SIM_START + (d - 1) * common.DAY
            weekday = (d - 1) % 7            # 0 = Monday
            weekend = weekday >= 5
            if weekend:
                if rng.random() > .18:
                    continue
                n_sess = int(rng.integers(1, 3))
            else:
                lo, hi = cfg["sessions"]
                n_sess = max(1, int(round(rng.integers(lo, hi + 1) * self.scale)))
                if rng.random() < .04:       # sick day / leave
                    continue
            h0, h1 = cfg["hours"]
            starts = sorted(rng.uniform(h0 * 3600, (h1 - 0.5) * 3600, n_sess))
            for s in starts:
                self.session(u, day0 + s, int(rng.integers(*cfg["ops"])), cfg)
            if not weekend and rng.random() < .05:    # benign hard case: late work 19-23h
                self.session(u, day0 + rng.uniform(19, 22.5) * 3600, int(rng.integers(5, 15)), cfg)
            if st.role == "analyst" and not weekend:
                if d in (8, 9) and rng.random() < .8:          # month-end report export (30-31 Mar)
                    self.bulk_export(u, day0 + rng.uniform(10, 16) * 3600)
                elif weekday == 4 and rng.random() < .5:       # weekly Friday report
                    self.bulk_export(u, day0 + rng.uniform(13, 16) * 3600, gap=(4, 15))
            if u in rewriters and not weekend and rng.random() < .35:
                self.rewrite_session(u, day0 + rng.uniform(10, 15) * 3600)

    # ---------------------------------------------------------------- attacks
    def files_at(self, u, ts):
        """The user's files at time ts, from replaying the planned creates/deletes/imports."""
        files = set(self.state[u].initial)
        for a in sorted(self.actions[u], key=lambda a: a["ts"]):
            if a["ts"] > ts:
                break
            if a["op"] in ("create", "import"):
                files.add(a["file"])
            elif a["op"] == "delete":
                files.discard(a["file"])
        return files

    def attack(self, u, scenario, day, others_files):
        """Adds one labelled episode on account u starting on `day`. Returns (start, end)."""
        rng, st = self.rng, self.state[u]
        day0 = common.SIM_START + (day - 1) * common.DAY
        tag = scenario
        if scenario == "off_hours":
            ts = day0 + rng.uniform(0.5, 4.5) * 3600
        else:   # any time 06-23h: attackers do not keep office hours, but often hide in them
            ts = day0 + rng.uniform(6, 22) * 3600
        start = ts
        files = sorted(self.files_at(u, start))
        rng.shuffle(files)
        if scenario == "ransomware":
            for f in files[: max(6, int(len(files) * rng.uniform(.7, 1.0)))]:
                self.op_read(u, ts, f=f, full=True, tag=tag)
                ts += rng.uniform(0.3, 2.0)
                self.op_write(u, ts, f=f, pos=0, n=int(rng.integers(200, 900)), tag=tag)
                ts += rng.uniform(0.3, 2.5)
        elif scenario == "exfiltration":
            for f in files[: max(6, int(len(files) * rng.uniform(.7, 1.0)))]:
                if rng.random() < .4:
                    self.op_simple(u, ts, "size", f=f, tag=tag)
                    ts += rng.uniform(0.2, 1.0)
                if rng.random() < .5:
                    self.op_simple(u, ts, "export", f=f, tag=tag)
                else:
                    self.op_read(u, ts, f=f, full=True, tag=tag)
                ts += rng.uniform(0.5, 3.0)
        elif scenario == "off_hours":
            for _ in range(int(rng.integers(15, 45))):
                self.do(u, ts, ["read", "read", "export", "write", "size"][int(rng.integers(5))], tag=tag)
                ts += rng.uniform(15, 90)
        elif scenario == "probing":
            for _ in range(int(rng.integers(12, 35))):
                r = rng.random()
                if r < .4:      # guessing the password
                    self._add(u, ts, "read", file=self._pick_file(u) or "x", pos=0, len=50, badpw=True,
                              tag=tag)
                elif r < .8 and others_files:   # another user's file: not_owner
                    f = others_files[int(rng.integers(len(others_files)))]
                    self._add(u, ts, ["read", "size", "check"][int(rng.integers(3))], file=f,
                              pos=0, len=100, tag=tag)
                else:           # guessed names: not_found
                    self._add(u, ts, "read", file=UserState.new_name(rng), pos=0, len=100, tag=tag)
                ts += rng.uniform(4, 45)
        elif scenario == "low_slow_ransomware":
            for f in files[: max(6, int(len(files) * rng.uniform(.4, .7)))]:
                self.op_read(u, ts, f=f, full=True, tag=tag)
                ts += rng.uniform(1, 5)
                self.op_write(u, ts, f=f, pos=0, n=int(rng.integers(200, 900)), tag=tag)
                ts += rng.uniform(180, 480)
        elif scenario == "low_slow_exfil":
            for f in files[: max(6, int(len(files) * rng.uniform(.4, .7)))]:
                if rng.random() < .5:
                    self.op_simple(u, ts, "export", f=f, tag=tag)
                else:
                    self.op_read(u, ts, f=f, full=True, tag=tag)
                ts += rng.uniform(180, 480)
        end = max(a["ts"] for a in self.actions[u] if a.get("tag") == tag and a["ts"] >= start)
        self.labels.append((u, round(start, 3), round(end, 3), scenario))
        return start, end


def count_windows(actions_by_user, labels, users, days):
    """(active windows, attack windows) for these users on these days, labelled by interval overlap."""
    days = set(days)
    act = att = 0
    by_user = defaultdict(list)
    for (u, s, e, _) in labels:
        by_user[u].append((s, e))
    for u in users:
        wins = {int(a["ts"] // WIN) for a in actions_by_user[u]
                if common.day_of(int(a["ts"])) in days and a["op"] != "health"}
        act += len(wins)
        for w in wins:
            ws, we = w * WIN, (w + 1) * WIN
            if any(s < we and e >= ws for (s, e) in by_user[u]):
                att += 1
    return act, att


def build_plan(users, roles, split, worker_of, seed, n_days, scale, small):
    """Builds benign + attack actions. Returns (actions per user, labels, rewriters, partition stats)."""
    rng = np.random.default_rng(seed)
    pl = Planner(users, roles, rng, n_days, scale, small)
    part_of = {u: p for p, us in split.items() for u in us}

    # one legitimate heavy rewriter per partition (benign hard case)
    rewriters = set()
    for p in ("fit", "val", "test"):
        cands = [u for u in split[p] if roles[u] == "clerk"] or split[p]
        rewriters.add(cands[int(rng.integers(len(cands)))])

    # Attacks are planned on top of benign activity; the victim's benign actions inside an
    # episode (+- 2 min) are removed, so a window is labelled attack only because of the attacker.
    snapshots = {u: None for u in users}
    for u in users:
        pl.plan_benign(u, rewriters)
        snapshots[u] = dict(pl.state[u].files)

    periods = {"fit": common.TRAIN_DAYS, "val": common.TRAIN_DAYS, "test": common.TEST_DAYS}
    episodes = []   # (user, scenario, day)

    def others_files(u):
        return [f for v in users if v != u and worker_of[v] == worker_of[u]
                for f in pl.state[v].initial]

    def used_days(u):
        return {d for (v, _, d) in episodes if v == u}

    def add_episode(p, scenario):
        cands = list(split[p])
        rng.shuffle(cands)
        for u in cands:
            free = [d for d in periods[p] if d not in used_days(u) and (d - 1) % 7 < 5
                    or (scenario == "off_hours" and d not in used_days(u))]
            if free:
                place(u, scenario, int(free[int(rng.integers(len(free)))]))
                return True
        return False

    def place(u, sc, d):
        episodes.append((u, sc, d))
        s, e = pl.attack(u, sc, d, others_files(u))
        pl.actions[u] = [a for a in pl.actions[u]
                         if a.get("tag") is not None or not (s - 120 <= a["ts"] <= e + 120)]

    for p in ("fit", "val", "test"):
        # every scenario appears in every partition; the fast ones (few windows each) several times
        for sc in SCENARIOS:
            for _ in range(MIN_EPISODES[sc]):
                add_episode(p, sc)
        # then more episodes until the MEASURED attack share reaches the target
        for _ in range(200):
            act, att = count_windows(pl.actions, pl.labels, split[p], periods[p])
            if att >= TARGET_SHARE * act:
                break
            add_episode(p, SCENARIOS[int(rng.integers(len(SCENARIOS)))])

    for u in users:
        pl.actions[u].sort(key=lambda a: a["ts"])

    stats = {}
    for p in ("fit", "val", "test"):
        act, att = count_windows(pl.actions, pl.labels, split[p], periods[p])
        stats[p] = dict(active_windows=act, attack_windows=att,
                        attack_share=round(att / act, 4) if act else 0.0,
                        episodes=sum(1 for (u, _, _) in episodes if part_of[u] == p))
    return pl, rewriters, stats


# minimum episodes per scenario per partition (fast scenarios cover only 1-3 windows each)
MIN_EPISODES = {"ransomware": 3, "exfiltration": 3, "off_hours": 1, "probing": 2,
                "low_slow_ransomware": 1, "low_slow_exfil": 1}


def fix_sizes(pl, users):
    """Re-derives every read length / write position from the time-ordered actions.

    Benign actions were planned before attacks, so the sizes stored in some actions may be stale once
    everything is sorted by time. Replaying the actions in order keeps every read and write valid.
    """
    for u in users:
        sizes = dict(pl.state[u].initial)
        keep = []
        for a in pl.actions[u]:
            op, f = a["op"], a.get("file")
            keep.append(a)
            if a.get("badpw") or op in ("health",) or a.get("tag") == "probing":
                continue
            if op not in ("create", "import") and f not in sizes:
                keep.pop()      # its file was removed by an earlier step: drop the action
                continue
            if op == "create":
                if f in sizes:
                    keep.pop()
                    continue
                sizes[f] = 0
            elif op == "import":
                sizes[f] = len(a["text"])
            elif op == "delete":
                sizes.pop(f, None)
            elif op == "read" and f in sizes:
                size = sizes[f]
                if a["pos"] >= size or a["pos"] + a["len"] > size:
                    if a.get("tag") or a["len"] >= size:
                        a["pos"], a["len"] = 0, max(size, 1)
                    else:
                        a["pos"] = int(min(a["pos"], max(size - a["len"], 0)))
                        a["len"] = int(min(a["len"], max(size - a["pos"], 1)))
            elif op == "write" and f in sizes:
                if a["pos"] > sizes[f]:
                    a["pos"] = sizes[f]
                sizes[f] += len(a["text"])
        pl.actions[u] = keep


# ============================================================================ execution
def run_cli(args, env, cwd):
    r = subprocess.run([SEFS] + args, env=env, cwd=cwd, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
    return r.returncode


def worker_run(job):
    """Executes the actions of one worker's users, in time order, on that worker's own store."""
    wid, wdir, master_src, users, passwords, files0, actions = job
    store = os.path.join(wdir, "store")
    cwd = os.path.join(wdir, "cwd")
    os.makedirs(store, exist_ok=True)
    os.makedirs(cwd, exist_ok=True)
    shutil.copyfile(master_src, os.path.join(store, "master.key"))
    os.chmod(os.path.join(store, "master.key"), 0o600)
    log = os.path.join(wdir, "events.csv")
    base = {k: v for k, v in os.environ.items() if not k.startswith("SEFS_")}
    base["SEFS_STORE"] = store
    rng = np.random.default_rng(wid + 1000)

    # setup (not logged): register users and import their initial files
    for u in users:
        env = dict(base, SEFS_PASSWORD=passwords[u])
        if run_cli(["register", u], env, cwd) != 0:
            raise RuntimeError("register failed in worker %d" % wid)
        for f, n in files0[u].items():
            with open(os.path.join(cwd, f), "w") as fh:
                fh.write(rand_text(rng, n))
            rc = run_cli(["import", u, f], env, cwd)
            os.remove(os.path.join(cwd, f))
            if rc != 0:
                raise RuntimeError("setup import failed in worker %d" % wid)

    fails = 0
    for a in actions:
        u, op = a["user"], a["op"]
        pw = passwords[u]
        if a.get("badpw"):
            pw = "Wrong" + secrets.token_hex(4) + "x"         # valid format, wrong password
        env = dict(base, SEFS_PASSWORD=pw, SEFS_EVENT_LOG=log, SEFS_SIM_TIME="%.3f" % a["ts"])
        if op == "read":
            args = ["read", u, a["file"], str(a["pos"]), str(a["len"])]
        elif op == "write":
            args = ["write", u, a["file"], str(a["pos"]), a["text"]]
        elif op in ("size", "check", "create", "delete"):
            args = [op, u, a["file"]]
        elif op == "export":
            args = ["export", u, a["file"], "out.tmp"]
        elif op == "health":
            args = ["health"]
        elif op == "import":
            with open(os.path.join(cwd, a["file"]), "w") as fh:
                fh.write(a["text"])
            args = ["import", u, a["file"]]
        else:
            continue
        rc = run_cli(args, env, cwd)
        if op == "import":
            os.remove(os.path.join(cwd, a["file"]))
        if op == "export" and os.path.exists(os.path.join(cwd, "out.tmp")):
            os.remove(os.path.join(cwd, "out.tmp"))
        if rc != 0 and not a.get("badpw") and not a.get("tag") == "probing":
            fails += 1
    return wid, log, len(actions), fails


# ============================================================================ main
def run(n_users=40, n_days=21, seed=7, workers=None, data_dir=None, sim_root=None, keep_store=False,
        small=False, scale=1.0, quiet=False):
    """Runs the whole simulation. Returns a summary dict; '_secrets' holds in-memory names and
    passwords (for the privacy test only; never written to disk)."""
    t0 = time.time()
    data_dir = os.path.abspath(data_dir or os.path.join(ROOT, "ml", "data"))
    sim_root = os.path.abspath(sim_root or os.path.join(ROOT, "store", "sim"))   # workers change cwd
    if not os.access(SEFS, os.X_OK):
        raise SystemExit("build/sefs not found: run make first")
    os.makedirs(data_dir, exist_ok=True)
    if os.path.exists(sim_root):
        shutil.rmtree(sim_root)
    os.makedirs(sim_root)
    master_dir = os.path.join(sim_root, "master")
    env = {k: v for k, v in os.environ.items() if not k.startswith("SEFS_")}
    env["SEFS_STORE"] = master_dir
    subprocess.run([SEFS, "keygen"], env=env, check=True, stdout=subprocess.DEVNULL)
    master_file = os.path.join(master_dir, "master.key")
    mkey = common.load_master_key(master_dir)

    users = ["simu%04d" % (i + 1) for i in range(n_users)]
    passwords = {u: "".join(secrets.choice(PW_CHARS) for _ in range(16)) for u in users}
    pseudo = {u: common.pseudonym(mkey, u) for u in users}
    # split on the user index (seeded with the simulation seed), so it is the same on every run
    # even though the master key and therefore the pseudonyms are new each time
    split_i = common.split_users(range(n_users), seed)
    split = {k: [users[i] for i in v] for k, v in split_i.items()}

    # roles stratified within each partition: ~50 % clerk, ~35 % analyst, >= 1 admin
    rng = np.random.default_rng(seed)
    roles = {}
    for p in ("fit", "val", "test"):
        us = list(split[p])
        rng.shuffle(us)
        n = len(us)
        n_admin = max(1, round(.15 * n))
        n_analyst = max(1, round(.35 * n))
        for i, u in enumerate(us):
            roles[u] = "admin" if i < n_admin else ("analyst" if i < n_admin + n_analyst else "clerk")

    n_workers = workers or max(1, min((os.cpu_count() or 2) - 1, n_users // 3))
    order = list(users)
    rng.shuffle(order)
    worker_of = {u: i % n_workers for i, u in enumerate(order)}

    tp = time.time()
    pl, rewriters, stats = build_plan(users, roles, split, worker_of, seed, n_days, scale, small)
    fix_sizes(pl, users)
    plan_s = time.time() - tp
    n_actions = sum(len(v) for v in pl.actions.values())
    if not quiet:
        print("plan: %d users, %d actions, %d attack episodes, %.1f s" %
              (n_users, n_actions, len(pl.labels), plan_s), flush=True)
        for p, s in stats.items():
            print("  %-4s %s" % (p, s), flush=True)

    jobs = []
    for w in range(n_workers):
        us = [u for u in users if worker_of[u] == w]
        acts = sorted((a for u in us for a in pl.actions[u]), key=lambda a: a["ts"])
        jobs.append((w, os.path.join(sim_root, "w%02d" % w), master_file, us,
                     {u: passwords[u] for u in us}, {u: pl.state[u].initial for u in us}, acts))
    te = time.time()
    with Pool(n_workers) as pool:
        results = pool.map(worker_run, jobs)
    exec_s = time.time() - te

    # merge worker logs, sorted by ts (stable: ties keep worker order)
    lines = []
    for (_, log, _, _) in results:
        if os.path.exists(log):
            with open(log) as fh:
                hdr = fh.readline().rstrip("\n")
                if hdr != common.LOG_HEADER:
                    raise RuntimeError("unexpected log header")
                lines.extend(fh.read().splitlines())
    lines.sort(key=lambda s: float(s.split(",", 1)[0]))
    ev_path = os.path.join(data_dir, "events.csv")
    with open(ev_path, "w") as fh:
        fh.write(common.LOG_HEADER + "\n")
        fh.write("\n".join(lines) + "\n")
    with open(os.path.join(data_dir, common.USERS_FILE), "w") as fh:   # index -> pseudonym, no names
        fh.write("user_index,user_pseudo\n")
        for i, u in enumerate(users):
            fh.write("%d,%s\n" % (i, pseudo[u]))
    with open(os.path.join(data_dir, "labels.csv"), "w") as fh:
        fh.write("user_pseudo,start,end,scenario\n")
        for (u, s, e, sc) in sorted(pl.labels, key=lambda r: r[1]):
            fh.write("%s,%.3f,%.3f,%s\n" % (pseudo[u], s, e, sc))

    summary = dict(
        n_users=n_users, n_days=n_days, seed=seed, small=small, scale=scale, workers=n_workers,
        events=len(lines), planned_actions=n_actions,
        planned_ops=dict(sorted(Counter(a["op"] for u in users for a in pl.actions[u]).items())),
        logged_ops=dict(sorted(Counter(l.split(",")[2] for l in lines).items())), attack_episodes=len(pl.labels),
        episodes_per_scenario={sc: sum(1 for l in pl.labels if l[3] == sc) for sc in SCENARIOS},
        unexpected_failures=sum(r[3] for r in results),
        plan_seconds=round(plan_s, 2), execute_seconds=round(exec_s, 2),
        total_seconds=round(time.time() - t0, 2),
        events_per_second=round(len(lines) / exec_s, 1) if exec_s else None,
        planned_partition_stats=stats,
        partition_users={p: sorted(pseudo[u] for u in us) for p, us in split.items()},
        partition_indices=split_i,
        roles={pseudo[u]: roles[u] for u in users},
        benign_rewriters=sorted(pseudo[u] for u in rewriters),
        sim_start=common.SIM_START,
    )
    with open(os.path.join(data_dir, "sim_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    if not keep_store:
        shutil.rmtree(sim_root)
    if not quiet:
        print("executed %d events in %.1f s (%d workers, %.0f events/s), %d unexpected failures" %
              (len(lines), exec_s, n_workers, summary["events_per_second"] or 0,
               summary["unexpected_failures"]), flush=True)
    summary["_secrets"] = dict(users=users, passwords=passwords,
                               texts=[a["text"] for u in users for a in pl.actions[u] if "text" in a],
                               sim_root=sim_root)
    return summary


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--small", action="store_true", help="12 users, lighter load (for tests)")
    ap.add_argument("--users", type=int)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--workers", type=int)
    ap.add_argument("--data", help="output directory (default ml/data)")
    ap.add_argument("--sim-root", help="temporary store root (default store/sim)")
    ap.add_argument("--keep-store", action="store_true")
    a = ap.parse_args()
    n_users = a.users or (12 if a.small else 40)
    run(n_users=n_users, seed=a.seed, workers=a.workers, data_dir=a.data, sim_root=a.sim_root,
        keep_store=a.keep_store, small=a.small, scale=0.5 if a.small else 1.0)


if __name__ == "__main__":
    main()
