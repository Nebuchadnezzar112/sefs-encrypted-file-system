"""Two full --small runs with fresh master keys give the same split and the same labels."""
from collections import Counter

import pandas as pd

import common


def _index_of(data):
    u = pd.read_csv(data / common.USERS_FILE, dtype={"user_pseudo": str})
    return dict(zip(u.user_pseudo, u.user_index))


def _label_counts(data):
    """Label counts keyed by user index (pseudonyms differ between runs, indices do not)."""
    idx = _index_of(data)
    lab = pd.read_csv(data / "labels.csv", dtype={"user_pseudo": str})
    episodes = Counter((idx[p], sc) for p, sc in zip(lab.user_pseudo, lab.scenario))
    f = pd.read_csv(data / "features.csv", dtype={"user_pseudo": str})
    f["user_index"] = f.user_pseudo.map(idx)
    assert f.user_index.notna().all()
    windows = f.groupby(["user_index", "scenario"])["label"].agg(["size", "sum"]).to_dict()
    return episodes, windows


def test_same_split_and_labels_with_fresh_keys(small_run, small_run_b):
    a, b = small_run / "data", small_run_b / "data"
    # fresh master keys: no pseudonym is shared between the two runs
    assert set(_index_of(a)).isdisjoint(_index_of(b))
    # identical split: the same user indices in each group
    _, idx_a, seed_a = common.load_split(a)
    _, idx_b, seed_b = common.load_split(b)
    assert seed_a == seed_b
    assert idx_a == idx_b
    # identical label counts
    ep_a, win_a = _label_counts(a)
    ep_b, win_b = _label_counts(b)
    assert ep_a == ep_b
    assert win_a == win_b
