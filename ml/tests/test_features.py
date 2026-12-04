"""Features: the per-user baseline uses past windows only; labels come from overlap with intervals."""
import numpy as np
import pandas as pd

import common
import features


def _events():
    rows = []
    t = common.SIM_START + 9 * 3600
    for i in range(30):
        for k in range(1 + i % 3):
            rows.append(dict(ts=t + i * 300 + k * 5.0, user_pseudo="aaaa", op="read", file_pseudo="f%d" % k,
                             position=0, length=10, bytes=10, result="ok", duration_us=1))
    return pd.DataFrame(rows)


CONTEXT = ["dev_events", "dev_bytes", "hour_rarity"]


def test_baseline_uses_only_past_windows():
    ev = _events()
    base = features.add_context(features.window_features(ev))
    later = ev.copy()
    cut = ev.ts.iloc[len(ev) // 2]
    burst = pd.DataFrame([dict(ts=cut + 3600 * 5 + j, user_pseudo="aaaa", op="write", file_pseudo="zz",
                               position=0, length=999, bytes=999, result="ok", duration_us=1)
                          for j in range(20)])
    later = pd.concat([later[later.ts <= cut], burst, later[later.ts > cut]])   # change the future only
    changed = features.add_context(features.window_features(later))
    past = base.win_start <= cut
    a = base.loc[past, CONTEXT].reset_index(drop=True)
    b = changed.loc[changed.win_start <= cut, CONTEXT].reset_index(drop=True)
    pd.testing.assert_frame_equal(a, b)
    # and the first window of a user has no past: neutral values
    assert base.iloc[0]["dev_events"] == 0 and base.iloc[0]["hour_rarity"] == 1.0


def test_labels_by_overlap():
    df = features.add_context(features.window_features(_events()))
    w = df.win_start.iloc[3]
    lab = pd.DataFrame([dict(user_pseudo="aaaa", start=w + 10, end=w + 20, scenario="probing")])
    out = features.add_labels(df.copy(), lab)
    assert out.label.sum() == 1 and out.loc[out.label == 1, "scenario"].item() == "probing"
    assert np.all(out.loc[out.label == 0, "scenario"] == "benign")


def test_every_feature_in_a_group_and_documented():
    import os
    from conftest import ROOT
    doc = open(os.path.join(ROOT, "docs", "DATA_DICTIONARY.md")).read()
    assert len(features.FEATURES) == len(set(features.FEATURES))
    for f in features.FEATURES:
        assert "`%s`" % f in doc, f
