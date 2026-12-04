"""Shared helpers for Part B: pseudonyms, the user split, the simulated calendar.

The pseudonym rule here is a copy of src/sefs_log.c (sefs_log_pseudonym). ml/tests/test_pseudonym.py
checks against the real C log that both give the same result.
"""
import hashlib
import hmac
import json
import os
import random
from datetime import datetime, timezone

# --- pseudonyms (same rule as src/sefs_log.c) -------------------------------------------------
PSEUDO_LABEL = b"sefs-log-pseudonym-v1"
PSEUDO_HEX = 16
MASTER_KEY_LEN = 16   # master.key = 16-byte key then 16-byte IV (docs/FORMAT.md section 4)
MASTER_FILE_LEN = 32

LOG_HEADER = "ts,user_pseudo,op,file_pseudo,position,length,bytes,result,duration_us"


def load_master_key(store_dir):
    """Returns the 16-byte master key (first half of <store>/master.key)."""
    with open(os.path.join(store_dir, "master.key"), "rb") as f:
        raw = f.read()
    if len(raw) != MASTER_FILE_LEN:
        raise ValueError("master.key must be exactly 32 bytes")
    return raw[:MASTER_KEY_LEN]


def pseudonym(master_key, name):
    """First 16 hex chars of HMAC-SHA256(k, name), k = HMAC-SHA256(master_key, label)."""
    k = hmac.new(master_key, PSEUDO_LABEL, hashlib.sha256).digest()
    return hmac.new(k, name.encode(), hashlib.sha256).hexdigest()[:PSEUDO_HEX]


# --- simulated calendar -----------------------------------------------------------------------
# Day 1 = Monday 23 March 2026 (UTC). Month-end (30-31 March) is then day 8-9, inside the training period.
SIM_START = int(datetime(2026, 3, 23, tzinfo=timezone.utc).timestamp())
DAY = 86400
N_DAYS = 21
TRAIN_DAYS = range(1, 15)   # days 1-14: training and validation
GAP_DAY = 15                # never used for training or testing
TEST_DAYS = range(16, 22)   # days 16-21: test


def day_of(ts):
    """Simulation day number (1-based) of a timestamp; works on numpy/pandas arrays too."""
    return (ts - SIM_START) // DAY + 1


# --- user split (no user in two groups) -------------------------------------------------------
# The split is made on the simulator's own user index (0 .. n_users-1), seeded with the simulation
# seed. It therefore does not depend on the master key, which is random per run (project rule):
# only the pseudonyms change between runs, never which users are in which group.
USERS_FILE = "users.csv"     # written by simulate.py: user_index,user_pseudo (no names)


def split_users(indices, seed):
    """Deterministic split of user indices into {'fit','val','test'} lists of ints (about 55/20/25 %).

    fit = train the models; val = choose thresholds/weights; test = final evaluation, used once.
    """
    users = sorted(set(int(i) for i in indices))
    random.Random(seed).shuffle(users)
    n = len(users)
    n_test = max(2, round(0.25 * n))
    n_val = max(2, round(0.20 * n))
    return {"test": sorted(users[:n_test]),
            "val": sorted(users[n_test:n_test + n_val]),
            "fit": sorted(users[n_test + n_val:])}


def load_split(data_dir):
    """Reads <data>/users.csv and the simulation seed from <data>/sim_summary.json.

    Returns (parts, indices, seed): parts = {group: sorted pseudonyms}, indices = {group: sorted ints}.
    """
    with open(os.path.join(data_dir, "sim_summary.json")) as fh:
        seed = json.load(fh)["seed"]
    pseudo_of = {}
    with open(os.path.join(data_dir, USERS_FILE)) as fh:
        if fh.readline().strip() != "user_index,user_pseudo":
            raise ValueError("unexpected users.csv header")
        for line in fh:
            i, p = line.strip().split(",")
            pseudo_of[int(i)] = p
    indices = split_users(pseudo_of, seed)
    parts = {k: sorted(pseudo_of[i] for i in v) for k, v in indices.items()}
    return parts, indices, seed
