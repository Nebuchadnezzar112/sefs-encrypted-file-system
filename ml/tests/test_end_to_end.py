"""`ml/run_part_b.sh --small` produces every output file, with sane contents."""
import json

import pandas as pd

RESULTS = ["metrics.csv", "per_scenario.csv", "ablation.csv", "run_info.json", "RESULTS.md",
           "pr_curves.png", "f1_bars.png", "scenario_recall_heatmap.png", "ablation.png"]


def test_all_outputs(small_run):
    res, data = small_run / "results", small_run / "data"
    for f in RESULTS:
        assert (res / f).is_file() and (res / f).stat().st_size > 0, f
    for f in ["events.csv", "labels.csv", "features.csv"]:
        assert (data / f).is_file(), f
    m = pd.read_csv(res / "metrics.csv")
    assert set(m.model) == {"LR", "RF", "XGB", "Rules", "EnsA-equal", "EnsA-tuned", "EnsB-stack"}
    assert m.f1_mean.between(0, 1).all() and m.pr_auc_mean.between(0, 1).all()
    info = json.loads((res / "run_info.json").read_text())
    for k in ("packages", "seeds", "git", "step_seconds"):
        assert k in info
    assert info["packages"]["scikit-learn"]
    assert "Answer." in (res / "RESULTS.md").read_text()
    abl = pd.read_csv(res / "ablation.csv")
    assert {"drop base model", "drop feature group", "window size"} <= set(abl.ablation)


def test_attacks_in_every_partition(small_run):
    import common
    import train_eval
    df = pd.read_csv(small_run / "data" / "features.csv", dtype={"user_pseudo": str})
    fit, val, test, _ = train_eval.split_frames(df, common.load_split(small_run / "data")[0])
    for part in (fit, val, test):
        assert part.label.sum() > 0
    assert set(test.scenario) - {"benign"} == set(__import__("simulate").SCENARIOS)
