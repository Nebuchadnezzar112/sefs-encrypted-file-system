"""Part B features: one row per (user, time window) with at least one event ("active window").

Input: events.csv (the unlabelled SEFS event log) and labels.csv (ground truth from the simulator).
Labels are joined ONLY here, after the features are computed, and only to add the target columns.
Every context feature that compares a user with their normal behaviour uses that user's PAST windows
only (expanding statistics shifted by one window), so no future information leaks into a row.

Feature groups (docs/DATA_DICTIONARY.md lists every column):
  volume, timing, file, outcome, context
"""
import argparse
import json
import os
import sys
import time

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

OPS = ["read", "write", "create", "delete", "encrypt", "decrypt", "size", "check"]
FAILS = ["auth_fail", "not_owner", "not_found", "integrity_fail", "invalid"]

FEATURE_GROUPS = {
    "volume": ["n_events"] + ["n_" + o for o in OPS] + ["bytes_read", "bytes_written"],
    "timing": ["mean_gap", "max_gap", "events_per_sec"],
    "file": ["distinct_files", "file_entropy", "write_pos0_share"],
    "outcome": ["n_" + r for r in FAILS] + ["fail_share"],
    "context": ["hour_sin", "hour_cos", "is_weekend", "dev_events", "dev_bytes", "hour_rarity"],
}
FEATURES = [f for g in FEATURE_GROUPS.values() for f in g]
META = ["user_pseudo", "window", "win_start", "day", "label", "scenario"]


def load_events(path):
    ev = pd.read_csv(path, dtype={"user_pseudo": str, "file_pseudo": str})
    return ev[ev["user_pseudo"] != "-"].copy()       # health checks have no user


def _entropy(counts):
    p = counts / counts.sum()
    return max(0.0, float(-(p * np.log2(p)).sum()))


def window_features(ev, win=60):
    """Volume, timing, file and outcome features per (user, window)."""
    ev = ev.sort_values(["user_pseudo", "ts"], kind="mergesort").copy()
    ev["window"] = (ev["ts"] // win).astype(np.int64)
    key = ["user_pseudo", "window"]
    g = ev.groupby(key, sort=True)

    out = g.size().rename("n_events").to_frame()
    op_counts = pd.crosstab([ev["user_pseudo"], ev["window"]], ev["op"])
    for o in OPS:
        out["n_" + o] = op_counts[o] if o in op_counts else 0
    ok = ev["result"] == "ok"
    out["bytes_read"] = ev.loc[ok & ev["op"].isin(["read", "decrypt"])].groupby(key)["bytes"].sum()
    out["bytes_written"] = ev.loc[ok & ev["op"].isin(["write", "encrypt"])].groupby(key)["bytes"].sum()

    # timing: gaps between consecutive events of the same user inside the window
    ev["gap"] = ev.groupby(key)["ts"].diff()
    out["mean_gap"] = g["gap"].mean()
    out["max_gap"] = g["gap"].max()
    span = g["ts"].max() - g["ts"].min()
    out["events_per_sec"] = out["n_events"] / np.maximum(span, 1.0)

    # file access
    out["distinct_files"] = g["file_pseudo"].nunique()
    fc = ev.groupby(key + ["file_pseudo"]).size()
    out["file_entropy"] = fc.groupby(level=[0, 1]).apply(lambda s: _entropy(s.to_numpy(float)))
    writes = ev["op"] == "write"
    w0 = ev.loc[writes].assign(p0=lambda d: (d["position"] == 0).astype(float))
    out["write_pos0_share"] = w0.groupby(key)["p0"].mean()

    # outcomes
    res_counts = pd.crosstab([ev["user_pseudo"], ev["window"]], ev["result"])
    for r in FAILS:
        out["n_" + r] = res_counts[r] if r in res_counts else 0
    out["fail_share"] = out[["n_" + r for r in FAILS]].sum(axis=1) / out["n_events"]

    out = out.fillna(0.0).reset_index()
    out["win_start"] = out["window"] * win
    return out


def add_context(df, win=60):
    """Hour, weekend and deviation from the user's OWN past windows (never the current or future ones)."""
    df = df.sort_values(["user_pseudo", "window"], kind="mergesort").reset_index(drop=True)
    secs = (df["win_start"] - common.SIM_START) % common.DAY
    hour = secs / 3600.0
    df["hour_sin"] = np.sin(2 * np.pi * hour / 24)
    df["hour_cos"] = np.cos(2 * np.pi * hour / 24)
    df["day"] = common.day_of(df["win_start"].astype(np.int64)).astype(int)
    df["is_weekend"] = (((df["day"] - 1) % 7) >= 5).astype(int)

    g = df.groupby("user_pseudo", sort=False)
    total_bytes = df["bytes_read"] + df["bytes_written"]
    for name, col in (("dev_events", df["n_events"]), ("dev_bytes", np.log1p(total_bytes))):
        past_mean = col.groupby(df["user_pseudo"]).transform(lambda s: s.shift(1).expanding().mean())
        past_std = col.groupby(df["user_pseudo"]).transform(lambda s: s.shift(1).expanding().std())
        df[name] = ((col - past_mean) / (past_std.fillna(0) + 1.0)).fillna(0.0)

    # hour_rarity = 1 - (share of the user's past windows that fell in this hour of the day)
    hr = hour.astype(int)
    df["_hr"] = hr
    df["_one"] = 1
    n_past = g.cumcount()                                         # windows before this one
    same_hour_past = df.groupby(["user_pseudo", "_hr"]).cumcount()  # earlier windows in this hour
    df["hour_rarity"] = np.where(n_past > 0, 1.0 - same_hour_past / n_past.clip(lower=1), 1.0)
    return df.drop(columns=["_hr", "_one"])


def add_labels(df, labels, win=60):
    """label = 1 if the window [start, start+win) overlaps an attack interval of the same user."""
    df["label"] = 0
    df["scenario"] = "benign"
    for row in labels.itertuples(index=False):
        m = ((df["user_pseudo"] == row.user_pseudo) & (df["win_start"] <= row.end) &
             (df["win_start"] + win > row.start))
        df.loc[m, "label"] = 1
        df.loc[m, "scenario"] = row.scenario
    return df


def build(events_path, labels_path, win=60):
    ev = load_events(events_path)
    df = add_context(window_features(ev, win), win)
    df = add_labels(df, pd.read_csv(labels_path, dtype={"user_pseudo": str}), win)
    return df[META + FEATURES]


def main():
    ap = argparse.ArgumentParser(description="Build window features from the SEFS event log")
    ap.add_argument("--data", default=os.path.join(common_root(), "ml", "data"))
    ap.add_argument("--window", type=int, default=60)
    ap.add_argument("--out", help="output CSV (default <data>/features.csv, or features_<W>s.csv)")
    a = ap.parse_args()
    t0 = time.time()
    df = build(os.path.join(a.data, "events.csv"), os.path.join(a.data, "labels.csv"), a.window)
    out = a.out or os.path.join(a.data, "features.csv" if a.window == 60 else
                                "features_%ds.csv" % a.window)
    df.to_csv(out, index=False)
    dt = time.time() - t0
    with open(os.path.splitext(out)[0] + "_timing.json", "w") as fh:
        json.dump({"window_s": a.window, "windows": int(len(df)), "seconds": round(dt, 3),
                   "attack_windows": int(df["label"].sum())}, fh)
    print("features: %d windows (%d attack, %.2f %%), window %d s, %.1f s (%.1f ms per 1000 windows)" %
          (len(df), df["label"].sum(), 100 * df["label"].mean(), a.window, dt,
           1000 * dt / max(len(df), 1) * 1000), flush=True)


def common_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


if __name__ == "__main__":
    main()
