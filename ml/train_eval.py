"""Part B models: individual models vs hybrid ensembles, evaluated once on unseen users and later days.

Split (ml/common.py): fit users / validation users on days 1-14, test users on days 16-21, day 15 is a
gap. Models are trained on the fit set only. Everything that is "tuned" (rule thresholds, ensemble
weights, every decision threshold) is chosen on the validation set and then frozen before the test set
is scored. Each configuration is repeated with several model seeds.

Models: Logistic Regression, Random Forest, XGBoost, threshold-rule baseline;
Ensemble A = soft voting (equal weights, validation-tuned weights); Ensemble B = stacking with an LR
meta-learner trained on out-of-fold predictions (GroupKFold by user).
"""
import argparse
import itertools
import json
import os
import sys
import time

import numpy as np
import pandas as pd
from scipy import stats
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from xgboost import XGBClassifier

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402
from features import FEATURE_GROUPS, FEATURES  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEEDS = [11, 22, 33, 44, 55]
BASE = ["LR", "RF", "XGB"]
INDIVIDUAL = ["LR", "RF", "XGB", "Rules"]
ENSEMBLES = ["EnsA-equal", "EnsA-tuned", "EnsB-stack"]
MODELS = INDIVIDUAL + ENSEMBLES


# ============================================================================ data and split
def split_frames(df, parts):
    """Returns (fit, val, test, parts). parts = {group: pseudonyms} from common.load_split.
    No user is in two of them; test days come after the gap."""
    train_days = set(common.TRAIN_DAYS)
    test_days = set(common.TEST_DAYS)
    fit = df[df["user_pseudo"].isin(parts["fit"]) & df["day"].isin(train_days)]
    val = df[df["user_pseudo"].isin(parts["val"]) & df["day"].isin(train_days)]
    test = df[df["user_pseudo"].isin(parts["test"]) & df["day"].isin(test_days)]
    return fit.reset_index(drop=True), val.reset_index(drop=True), test.reset_index(drop=True), parts


# ============================================================================ models
def _signed_log(x):
    return np.sign(x) * np.log1p(np.abs(x))


def make_base(name, seed, n_trees, pos_weight):
    if name == "LR":   # signed log tames heavy-tailed counts; the scaler is fitted on fit data only
        return Pipeline([("log", FunctionTransformer(_signed_log)), ("scaler", StandardScaler()),
                         ("lr", LogisticRegression(class_weight="balanced", max_iter=5000,
                                                   random_state=seed))])
    if name == "RF":
        return RandomForestClassifier(n_estimators=n_trees, min_samples_leaf=2,
                                      class_weight="balanced_subsample", n_jobs=-1, random_state=seed)
    if name == "XGB":
        return XGBClassifier(n_estimators=n_trees, max_depth=4, learning_rate=0.08, subsample=0.8,
                             colsample_bytree=0.8, scale_pos_weight=pos_weight, eval_metric="logloss",
                             tree_method="hist", n_jobs=-1, random_state=seed)
    raise ValueError(name)


class RuleBaseline:
    """Hand-made detector: alarm if ANY of a few interpretable features reaches its threshold.

    Thresholds are tuned on the validation set (coordinate search, max F1). score = max over rules of
    feature / threshold, so score >= 1 means "a rule fired"; the score also gives a PR curve.
    """
    RULES = ["writes_at_0", "bytes_read", "failures", "hour_rarity", "n_events"]

    @staticmethod
    def rule_values(X):
        return pd.DataFrame({
            "writes_at_0": X["n_write"] * X["write_pos0_share"],
            "bytes_read": X["bytes_read"],
            "failures": X["n_auth_fail"] + X["n_not_owner"] + X["n_not_found"],
            "hour_rarity": X["hour_rarity"],
            "n_events": X["n_events"],
        })

    def fit(self, X_val, y_val):
        R = self.rule_values(X_val)
        cands = {r: np.unique(np.quantile(R[r], np.linspace(0.5, 1.0, 41))) for r in self.RULES}
        thr = {r: np.inf for r in self.RULES}

        def f1_of(t):
            pred = np.zeros(len(R), bool)
            for r in self.RULES:
                if np.isfinite(t[r]) and t[r] > 0:
                    pred |= R[r].to_numpy() >= t[r]
            return _f1(y_val, pred)

        best = 0.0
        for _ in range(3):                       # a few passes of coordinate search
            for r in self.RULES:
                for c in list(cands[r]) + [np.inf]:
                    if np.isfinite(c) and c <= 0:
                        continue
                    t = dict(thr, **{r: c})
                    f = f1_of(t)
                    if f > best + 1e-12:
                        best, thr = f, t
        self.thresholds = thr
        return self

    def score(self, X):
        R = self.rule_values(X)
        s = np.zeros(len(R))
        for r, t in self.thresholds.items():
            if np.isfinite(t) and t > 0:
                s = np.maximum(s, R[r].to_numpy() / t)
        return s


# ============================================================================ metrics
def _f1(y, pred):
    tp = np.sum(pred & (y == 1))
    fp = np.sum(pred & (y == 0))
    fn = np.sum(~pred & (y == 1))
    return 2 * tp / (2 * tp + fp + fn) if tp else 0.0


def best_threshold(y, s):
    """Threshold with the highest F1 on (y, s): chosen on validation, then frozen."""
    p, r, t = precision_recall_curve(y, s)
    f = np.where(p[:-1] + r[:-1] > 0, 2 * p[:-1] * r[:-1] / (p[:-1] + r[:-1] + 1e-12), 0)
    i = int(np.argmax(f))
    return float(t[i]), float(f[i])


def evaluate(y, s, thr, scen):
    pred = s >= thr
    tp = int(np.sum(pred & (y == 1)))
    fp = int(np.sum(pred & (y == 0)))
    fn = int(np.sum(~pred & (y == 1)))
    n_benign = int(np.sum(y == 0))
    m = dict(precision=tp / (tp + fp) if tp + fp else 0.0, recall=tp / (tp + fn) if tp + fn else 0.0,
             f1=_f1(y, pred), pr_auc=float(average_precision_score(y, s)),
             false_alarms_per_1000=1000.0 * fp / n_benign if n_benign else 0.0, tp=tp, fp=fp, fn=fn)
    per = {sc: float(pred[scen == sc].mean()) for sc in sorted(set(scen)) if sc != "benign"}
    return m, per, pred


# ============================================================================ one run
def run_once(fit, val, test, feats, seed, n_trees, models=MODELS, tune_grid=0.1):
    """Trains and scores every requested model for one seed. Returns {model: result dict}."""
    Xf, yf = fit[feats], fit["label"].to_numpy()
    Xv, yv = val[feats], val["label"].to_numpy()
    Xt, yt = test[feats], test["label"].to_numpy()
    pos_w = float((yf == 0).sum()) / max(1, (yf == 1).sum())
    out, fitted, sv, st, ttrain, tinfer = {}, {}, {}, {}, {}, {}

    need_base = [b for b in BASE if b in models or any(m.startswith("Ens") for m in models)]
    for b in need_base:
        m = make_base(b, seed, n_trees, pos_w)
        t0 = time.perf_counter()
        m.fit(Xf, yf)
        ttrain[b] = time.perf_counter() - t0
        sv[b] = m.predict_proba(Xv)[:, 1]
        t0 = time.perf_counter()
        st[b] = m.predict_proba(Xt)[:, 1]
        tinfer[b] = time.perf_counter() - t0
        fitted[b] = m

    if "Rules" in models:
        need = ["n_write", "write_pos0_share", "bytes_read", "n_auth_fail", "n_not_owner",
                "n_not_found", "hour_rarity", "n_events"]
        t0 = time.perf_counter()
        rb = RuleBaseline().fit(val[need], yv)
        ttrain["Rules"] = time.perf_counter() - t0
        sv["Rules"] = rb.score(val[need])
        t0 = time.perf_counter()
        st["Rules"] = rb.score(test[need])
        tinfer["Rules"] = time.perf_counter() - t0
        out_extra = {"rule_thresholds": {k: (None if not np.isfinite(v) else float(v))
                                         for k, v in rb.thresholds.items()}}
    else:
        out_extra = {}

    base_train = sum(ttrain.get(b, 0) for b in BASE)
    base_infer = sum(tinfer.get(b, 0) for b in BASE)
    if "EnsA-equal" in models:
        sv["EnsA-equal"] = np.mean([sv[b] for b in BASE], axis=0)
        st["EnsA-equal"] = np.mean([st[b] for b in BASE], axis=0)
        ttrain["EnsA-equal"], tinfer["EnsA-equal"] = base_train, base_infer
    if "EnsA-tuned" in models:
        steps = int(round(1 / tune_grid))
        best_w, best_ap = None, -1.0
        for i, j in itertools.product(range(steps + 1), repeat=2):
            if i + j > steps:
                continue
            w = np.array([i, j, steps - i - j]) / steps
            ap = average_precision_score(yv, sum(w[k] * sv[b] for k, b in enumerate(BASE)))
            if ap > best_ap + 1e-12:
                best_ap, best_w = ap, w
        sv["EnsA-tuned"] = sum(best_w[k] * sv[b] for k, b in enumerate(BASE))
        st["EnsA-tuned"] = sum(best_w[k] * st[b] for k, b in enumerate(BASE))
        ttrain["EnsA-tuned"], tinfer["EnsA-tuned"] = base_train, base_infer
        out_extra["ensA_weights"] = dict(zip(BASE, map(float, best_w)))
    if "EnsB-stack" in models:
        t0 = time.perf_counter()
        groups = fit["user_pseudo"].to_numpy()
        n_splits = min(5, len(set(groups)))
        oof = np.zeros((len(fit), len(BASE)))
        for tr, te in GroupKFold(n_splits=n_splits).split(Xf, yf, groups):
            ytr = yf[tr]
            pw = float((ytr == 0).sum()) / max(1, (ytr == 1).sum())
            for k, b in enumerate(BASE):
                m = make_base(b, seed, n_trees, pw)
                m.fit(Xf.iloc[tr], ytr)
                oof[te, k] = m.predict_proba(Xf.iloc[te])[:, 1]
        meta = LogisticRegression(max_iter=2000, random_state=seed).fit(oof, yf)
        ttrain["EnsB-stack"] = base_train + time.perf_counter() - t0
        sv["EnsB-stack"] = meta.predict_proba(np.column_stack([sv[b] for b in BASE]))[:, 1]
        t0 = time.perf_counter()
        st["EnsB-stack"] = meta.predict_proba(np.column_stack([st[b] for b in BASE]))[:, 1]
        tinfer["EnsB-stack"] = base_infer + time.perf_counter() - t0
        out_extra["stack_coef"] = dict(zip(BASE, map(float, meta.coef_[0])))

    scen = test["scenario"].to_numpy()
    for name in models:
        thr, vf1 = best_threshold(yv, sv[name])            # frozen from here on
        m, per, pred = evaluate(yt, st[name], thr, scen)   # the one look at the test set
        m.update(val_f1=vf1, threshold=thr, train_s=ttrain[name],
                 infer_ms_per_1000=1000.0 * 1000.0 * tinfer[name] / max(1, len(test)))
        out[name] = dict(metrics=m, per_scenario=per, pred=pred, score=st[name], val_score=sv[name])
    out["_extra"] = out_extra
    out["_fitted"] = fitted
    return out


def run_seeds(fit, val, test, feats, seeds, n_trees, models=MODELS):
    return {s: run_once(fit, val, test, feats, s, n_trees, models) for s in seeds}


def summarise(runs, models):
    rows = []
    for name in models:
        ms = pd.DataFrame([runs[s][name]["metrics"] for s in runs])
        row = {"model": name, "kind": "ensemble" if name.startswith("Ens") else "individual",
               "n_seeds": len(runs)}
        for c in ["precision", "recall", "f1", "pr_auc", "false_alarms_per_1000", "val_f1",
                  "threshold", "train_s", "infer_ms_per_1000"]:
            row[c + "_mean"] = ms[c].mean()
            row[c + "_std"] = ms[c].std(ddof=1) if len(ms) > 1 else 0.0
        rows.append(row)
    return pd.DataFrame(rows)


# ============================================================================ statistics
def compare(runs, best_ens, best_ind, test, n_boot=2000, seed=0):
    seeds = sorted(runs)
    f_e = np.array([runs[s][best_ens]["metrics"]["f1"] for s in seeds])
    f_i = np.array([runs[s][best_ind]["metrics"]["f1"] for s in seeds])
    res = {"best_ensemble": best_ens, "best_individual": best_ind, "seeds": seeds,
           "f1_ensemble": f_e.tolist(), "f1_individual": f_i.tolist(),
           "mean_f1_difference": float(np.mean(f_e - f_i))}
    if len(seeds) > 1 and np.any(f_e != f_i):
        t = stats.ttest_rel(f_e, f_i)
        res["paired_t_p"] = float(t.pvalue) if np.isfinite(t.pvalue) else None
        try:
            res["wilcoxon_p"] = float(stats.wilcoxon(f_e, f_i).pvalue)
        except ValueError:
            res["wilcoxon_p"] = None
    else:
        res["paired_t_p"] = res["wilcoxon_p"] = None
    y = test["label"].to_numpy()
    mc = []
    for s in seeds:
        ce = runs[s][best_ens]["pred"] == (y == 1)
        ci = runs[s][best_ind]["pred"] == (y == 1)
        b, c = int(np.sum(ce & ~ci)), int(np.sum(~ce & ci))
        p = float(stats.binomtest(min(b, c), b + c, 0.5).pvalue) if b + c else 1.0
        mc.append({"seed": s, "ensemble_right_only": b, "individual_right_only": c, "p": p})
    res["mcnemar"] = mc
    # paired bootstrap over test windows (first seed): 95 % interval for the F1 difference
    rng = np.random.default_rng(seed)
    pe, pi = runs[seeds[0]][best_ens]["pred"], runs[seeds[0]][best_ind]["pred"]
    diffs = []
    for _ in range(n_boot):
        idx = rng.integers(0, len(y), len(y))
        diffs.append(_f1(y[idx], pe[idx]) - _f1(y[idx], pi[idx]))
    res["bootstrap_f1_diff_ci95"] = [float(np.percentile(diffs, 2.5)), float(np.percentile(diffs, 97.5))]
    return res


# ============================================================================ main
def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", default=os.path.join(ROOT, "ml", "data"))
    ap.add_argument("--results", default=os.path.join(ROOT, "ml", "results"))
    ap.add_argument("--small", action="store_true", help="2 seeds, 100 trees (quick test run)")
    a = ap.parse_args()
    os.makedirs(a.results, exist_ok=True)
    seeds = SEEDS[:2] if a.small else SEEDS
    n_trees = 100 if a.small else 300
    t_all = time.time()

    df = pd.read_csv(os.path.join(a.data, "features.csv"), dtype={"user_pseudo": str})
    parts, split_idx, split_seed = common.load_split(a.data)
    fit, val, test, parts = split_frames(df, parts)
    summ_path = os.path.join(a.data, "sim_summary.json")
    if os.path.exists(summ_path):   # the simulator placed attacks using the same split: check it
        sim_parts = json.load(open(summ_path))["partition_users"]
        if {k: sorted(v) for k, v in sim_parts.items()} != parts:
            raise SystemExit("user split differs from the simulator's split")
    print("split: fit %d windows (%d attack, %d users), val %d (%d, %d users), test %d (%d, %d users)" % (
        len(fit), fit["label"].sum(), fit["user_pseudo"].nunique(), len(val), val["label"].sum(),
        val["user_pseudo"].nunique(), len(test), test["label"].sum(), test["user_pseudo"].nunique()),
        flush=True)

    # ---- main experiment
    t0 = time.time()
    runs = run_seeds(fit, val, test, FEATURES, seeds, n_trees)
    main_s = time.time() - t0
    metrics = summarise(runs, MODELS)
    metrics.to_csv(os.path.join(a.results, "metrics.csv"), index=False, float_format="%.6g")
    per_seed = pd.DataFrame([dict(model=m, seed=s, **runs[s][m]["metrics"]) for s in seeds for m in MODELS])
    per_seed.to_csv(os.path.join(a.results, "metrics_per_seed.csv"), index=False, float_format="%.6g")

    scen_rows = []
    for m in MODELS:
        for sc in sorted(set(test["scenario"]) - {"benign"}):
            vals = [runs[s][m]["per_scenario"][sc] for s in seeds]
            scen_rows.append(dict(model=m, scenario=sc, test_windows=int((test["scenario"] == sc).sum()),
                                  recall_mean=np.mean(vals),
                                  recall_std=np.std(vals, ddof=1) if len(vals) > 1 else 0.0))
    pd.DataFrame(scen_rows).to_csv(os.path.join(a.results, "per_scenario.csv"), index=False,
                                   float_format="%.6g")

    # best models chosen on VALIDATION F1 (the test set does not pick the winner)
    vf = metrics.set_index("model")["val_f1_mean"]
    best_ind = vf[INDIVIDUAL].idxmax()
    best_ens = vf[ENSEMBLES].idxmax()
    comp = compare(runs, best_ens, best_ind, test)
    comp["extras_first_seed"] = runs[seeds[0]]["_extra"]

    # scores of the first seed, for the PR-curve figure (ml/data: regenerated, not tracked)
    sc = pd.DataFrame({m: runs[seeds[0]][m]["score"] for m in MODELS})
    sc["label"] = test["label"].to_numpy()
    sc.to_csv(os.path.join(a.data, "test_scores_first_seed.csv"), index=False, float_format="%.6g")

    # ---- ablation: one change at a time
    abl = []

    def add(ablation, change, model, rr, ref):
        f1s = [rr[s][model]["metrics"]["f1"] for s in rr]
        aps = [rr[s][model]["metrics"]["pr_auc"] for s in rr]
        abl.append(dict(ablation=ablation, change=change, model=model, f1_mean=np.mean(f1s),
                        f1_std=np.std(f1s, ddof=1) if len(f1s) > 1 else 0.0, pr_auc_mean=np.mean(aps),
                        pr_auc_std=np.std(aps, ddof=1) if len(aps) > 1 else 0.0,
                        delta_f1_vs_reference=np.mean(f1s) - ref))
    t0 = time.time()
    ref_ens = metrics.set_index("model").loc[best_ens, "f1_mean"]
    ref_ind = metrics.set_index("model").loc[best_ind, "f1_mean"]
    ref_eq = metrics.set_index("model").loc["EnsA-equal", "f1_mean"]
    add("reference", "all features, 60 s windows", best_ens, runs, ref_ens)
    add("reference", "all features, 60 s windows", best_ind, runs, ref_ind)
    yv, yt = val["label"].to_numpy(), test["label"].to_numpy()
    scen = test["scenario"].to_numpy()
    for drop in BASE:             # Ensemble A (equal weights) without one base model: no retraining
        keep = [b for b in BASE if b != drop]
        rr = {}
        for s in seeds:
            v = np.mean([runs[s][b]["val_score"] for b in keep], axis=0)
            t = np.mean([runs[s][b]["score"] for b in keep], axis=0)
            thr, _ = best_threshold(yv, v)
            m, per, _p = evaluate(yt, t, thr, scen)
            rr[s] = {"EnsA-equal": {"metrics": m}}
        add("drop base model", "EnsA-equal without " + drop, "EnsA-equal", rr, ref_eq)
    for g, cols in FEATURE_GROUPS.items():    # drop one feature group: retrain
        feats = [f for f in FEATURES if f not in cols]
        rr = run_seeds(fit, val, test, feats, seeds, n_trees, models=_needed(best_ens, best_ind))
        add("drop feature group", "without " + g, best_ens, rr, ref_ens)
        if best_ind != "Rules":
            add("drop feature group", "without " + g, best_ind, rr, ref_ind)
        print("  ablation: without %s done" % g, flush=True)
    for w in (30, 120):                       # different window size: features recomputed
        p = os.path.join(a.data, "features_%ds.csv" % w)
        if not os.path.exists(p):
            print("  (skipping window %d s: %s missing)" % (w, p))
            continue
        dw = pd.read_csv(p, dtype={"user_pseudo": str})
        fw, vw, tw, _ = split_frames(dw, parts)
        rr = run_seeds(fw, vw, tw, FEATURES, seeds, n_trees, models=_needed(best_ens, best_ind))
        add("window size", "%d s windows" % w, best_ens, rr, ref_ens)
        add("window size", "%d s windows" % w, best_ind, rr, ref_ind)
        print("  ablation: window %d s done" % w, flush=True)
    abl_s = time.time() - t0
    pd.DataFrame(abl).to_csv(os.path.join(a.results, "ablation.csv"), index=False, float_format="%.6g")

    info = dict(seeds=seeds, n_trees=n_trees, small=a.small, split_seed=split_seed, split_indices=split_idx,
                split_sizes={k: len(v) for k, v in parts.items()},
                windows={"fit": len(fit), "val": len(val), "test": len(test)},
                attack_windows={"fit": int(fit["label"].sum()), "val": int(val["label"].sum()),
                                "test": int(test["label"].sum())},
                main_experiment_seconds=round(main_s, 1), ablation_seconds=round(abl_s, 1),
                total_seconds=round(time.time() - t_all, 1))
    comp["run"] = info
    with open(os.path.join(a.results, "stats.json"), "w") as fh:
        json.dump(comp, fh, indent=2, default=float)
    print(metrics[["model", "f1_mean", "f1_std", "pr_auc_mean", "val_f1_mean"]].to_string(index=False))
    print("best individual (validation): %s, best ensemble (validation): %s" % (best_ind, best_ens))
    print("train_eval: main %.1f s, ablation %.1f s" % (main_s, abl_s), flush=True)


def _needed(best_ens, best_ind):
    need = {best_ens, best_ind}
    if best_ens.startswith("Ens"):
        need |= set(BASE)
    return [m for m in MODELS if m in need]


if __name__ == "__main__":
    main()
