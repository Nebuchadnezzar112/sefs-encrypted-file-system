"""The split: disjoint users, test days after the gap, scaler fitted on training data only."""
import numpy as np
import pandas as pd

import common
import train_eval
from features import FEATURES


def _toy(n_users=20):
    rows = []
    rng = np.random.default_rng(0)
    for u in range(n_users):
        for d in range(1, 22):
            for k in range(3):
                r = {f: rng.random() for f in FEATURES}
                r.update(user_pseudo="u%02d" % u, day=d, label=int(rng.random() < .1),
                         scenario="benign", window=d * 100 + k)
                rows.append(r)
    return pd.DataFrame(rows)


def _toy_parts(n_users=20, seed=7):
    idx = common.split_users(range(n_users), seed)
    return {k: ["u%02d" % i for i in v] for k, v in idx.items()}


def test_split_users_disjoint_and_deterministic():
    users = list(range(40))
    a, b = common.split_users(users, 7), common.split_users(list(reversed(users)), 7)
    assert a == b                                   # input order does not matter, only the seed
    assert a == common.split_users(range(40), 7)
    s = [set(a[k]) for k in ("fit", "val", "test")]
    assert not (s[0] & s[1]) and not (s[0] & s[2]) and not (s[1] & s[2])
    assert set().union(*s) == set(users)
    assert [len(a[k]) for k in ("fit", "val", "test")] == [22, 8, 10]


def test_frames_days_and_users():
    fit, val, test, parts = train_eval.split_frames(_toy(), _toy_parts())
    assert set(fit.user_pseudo).isdisjoint(test.user_pseudo)
    assert set(val.user_pseudo).isdisjoint(test.user_pseudo)
    assert set(fit.user_pseudo).isdisjoint(val.user_pseudo)
    assert fit.day.max() <= 14 and val.day.max() <= 14
    assert test.day.min() >= 16
    assert common.GAP_DAY not in set(fit.day) | set(val.day) | set(test.day)
    assert test.day.min() > common.GAP_DAY > max(fit.day.max(), val.day.max())


def test_scaler_fitted_on_fit_set_only():
    df = _toy()
    fit, val, test, _ = train_eval.split_frames(df, _toy_parts())
    test = test.copy()
    test[FEATURES] += 100.0           # make other data very different: it must not move the scaler
    m = train_eval.make_base("LR", 0, 10, 1.0).fit(fit[FEATURES], fit["label"])
    sc = m.named_steps["scaler"]
    expected = train_eval._signed_log(fit[FEATURES].to_numpy()).mean(axis=0)
    assert np.allclose(sc.mean_, expected)
    alldata = train_eval._signed_log(pd.concat([fit, val, test])[FEATURES].to_numpy()).mean(axis=0)
    assert not np.allclose(sc.mean_, alldata)
