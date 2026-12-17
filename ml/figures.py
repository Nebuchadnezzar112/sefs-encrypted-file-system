"""Part B report: PNG figures, run_info.json and the auto-generated RESULTS.md.

Every model keeps one colour in all charts. Values are printed on the charts and lines also differ by
style and marker, so nothing depends on colour alone.

    python ml/figures.py                  charts, run_info.json and RESULTS.md after a full run
    python ml/figures.py --charts-only    redraw the charts from the saved files in ml/results/
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from importlib import metadata

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import precision_recall_curve  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS = ["LR", "RF", "XGB", "Rules", "EnsA-equal", "EnsA-tuned", "EnsB-stack"]
INDIVIDUAL, ENSEMBLES = MODELS[:4], MODELS[4:]
# One fixed colour per model, the same in every chart (an order that stays distinct for
# colour-blind readers), plus a line style and marker so lines are never told apart by colour alone.
STYLE = {   # (colour, line style, marker)
    "LR": ("#257de0", (0, (4, 2)), "o"),
    "RF": ("#f47230", (0, (6, 1.5, 1, 1.5)), "s"),
    "XGB": ("#00b894", "-", "^"),
    "Rules": ("#f2a600", (0, (1.5, 1.5)), "X"),
    "EnsA-equal": ("#ee7fac", "-", "D"),
    "EnsA-tuned": ("#008a17", (0, (6, 1.5)), "v"),
    "EnsB-stack": ("#6a4ce2", (0, (2, 1.5)), "P"),
}
FULL = {"LR": "Logistic regression", "RF": "Random forest", "XGB": "XGBoost", "Rules": "Rules (baseline)",
        "EnsA-equal": "EnsA-equal", "EnsA-tuned": "EnsA-tuned", "EnsB-stack": "EnsB-stack"}
INK, INK2, GRID = "#191919", "#555555", "#e7e7e7"
BLUES = LinearSegmentedColormap.from_list("recall", ["#eef5fe", "#9dc8f7", "#338ced", "#0e3d7e"])
SCORES = "test_scores_first_seed.csv"
PACKAGES = ["numpy", "pandas", "scipy", "scikit-learn", "xgboost", "matplotlib", "pytest"]

plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.7, "axes.axisbelow": True,
                     "axes.edgecolor": "#c2c2c2", "text.color": INK, "axes.labelcolor": INK2,
                     "axes.titleweight": "bold", "axes.titlesize": 12, "axes.titlelocation": "left",
                     "xtick.color": INK2, "ytick.color": INK2, "savefig.dpi": 200})


def save(fig, res, name):
    fig.tight_layout()
    fig.savefig(os.path.join(res, name))
    plt.close(fig)


def fig_pr(res):
    """Two panels, so that no panel has more than four lines. XGBoost is in both for comparison."""
    sc = pd.read_csv(os.path.join(res, SCORES))
    y = sc["label"].to_numpy()
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.6), sharey=True)
    for ax, models, title in ((axes[0], INDIVIDUAL, "Individual models"),
                              (axes[1], ["XGB"] + ENSEMBLES, "Ensembles, with XGBoost")):
        for m in models:
            p, r, _ = precision_recall_curve(y, sc[m].to_numpy())
            c, ls, _ = STYLE[m]
            ax.plot(r, p, color=c, linestyle=ls, linewidth=2.2, label=FULL[m])
        ax.axhline(y.mean(), color="#9c9c9c", linewidth=1, linestyle=":")
        ax.text(0.02, y.mean() + 0.02, "random guess (%.3f)" % y.mean(), color=INK2, fontsize=8.5)
        ax.set(xlabel="Recall (share of attacks caught)", xlim=(0, 1.02), ylim=(0, 1.04), title=title)
        ax.legend(loc="center left", bbox_to_anchor=(0.02, 0.35), fontsize=9, frameon=False)
    axes[0].set_ylabel("Precision (share of alerts that are real)")
    save(fig, res, "pr_curves.png")


def fig_f1(metrics, res):
    m = metrics.set_index("model").loc[MODELS]
    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    xs = [0, 1, 2, 3, 4.5, 5.5, 6.5]
    for x, name in zip(xs, MODELS):
        f, sd = m.loc[name, "f1_mean"], m.loc[name, "f1_std"]
        ax.bar(x, f, width=0.72, color=STYLE[name][0], yerr=sd if sd > 0 else None, capsize=4,
               error_kw={"elinewidth": 1.3, "ecolor": INK})
        ax.text(x, f + sd + 0.018, "%.3f" % f, ha="center", fontsize=10.5, fontweight="bold")
    ax.text(1.5, 1.07, "Individual models", ha="center", fontsize=10, color=INK2)
    ax.text(5.5, 1.07, "Ensembles (models combined)", ha="center", fontsize=10, color=INK2)
    ax.set_xticks(xs, [FULL[n].replace(" ", "\n", 1) for n in MODELS], color=INK)
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, 1.13)
    ax.set_yticks(np.arange(0, 1.01, 0.2))
    ax.set_ylabel("Test F1 (mean of 5 seeds, bar = 1 std)" if m["n_seeds"].max() == 5 else "Test F1 (mean)")
    ax.set_title("F1 on unseen users and later days")
    ax.grid(axis="x", visible=False)
    save(fig, res, "f1_bars.png")


def fig_seeds(per_seed, res):
    """Every single run: shows how much the models overlap."""
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    for i, name in enumerate(MODELS[::-1]):
        f = np.sort(per_seed.loc[per_seed["model"] == name, "f1"].to_numpy())
        ax.plot([f.min(), f.max()], [i, i], color=STYLE[name][0], linewidth=2, alpha=0.45, zorder=2)
        ax.scatter(f, [i] * len(f), s=75, color=STYLE[name][0], edgecolor="white", linewidth=1.2, zorder=3)
        ax.plot([f.mean()] * 2, [i - 0.3, i + 0.3], color=INK, linewidth=2, zorder=4)
        ax.text(1.0, i, "mean %.3f" % f.mean(), va="center", ha="right", fontsize=9.5,
                transform=ax.get_yaxis_transform())
    ax.axhline(2.5, color="#c2c2c2", linewidth=1)
    ax.set_yticks(range(len(MODELS)), [FULL[n] for n in MODELS[::-1]], color=INK)
    lo, hi = per_seed["f1"].min(), per_seed["f1"].max()
    ax.set_xlim(lo - 0.02, hi + 0.25 * (hi - lo) + 0.02)
    ax.set_xlabel("Test F1 (one dot per seed, black line = mean)")
    ax.set_title("F1 in every repeat (five seeds per model)")
    ax.grid(axis="y", visible=False)
    save(fig, res, "f1_per_seed.png")


def fig_heatmap(per, res):
    piv = per.pivot(index="model", columns="scenario", values="recall_mean").loc[MODELS]
    n = per.drop_duplicates("scenario").set_index("scenario")["test_windows"]
    names = {"exfiltration": "Data theft", "low_slow_exfil": "Slow\ndata theft", "ransomware": "Ransomware",
             "low_slow_ransomware": "Slow\nransomware", "off_hours": "Off-hours", "probing": "Probing"}
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    im = ax.imshow(piv.to_numpy(), cmap=BLUES, vmin=0, vmax=1, aspect="auto")
    for i in range(piv.shape[0]):
        for j in range(piv.shape[1]):
            v = piv.iat[i, j]
            ax.text(j, i, "%.2f" % v, ha="center", va="center", fontsize=10,
                    color="white" if v > 0.6 else INK)
    ax.set_xticks(range(piv.shape[1]), ["%s\n(n=%d)" % (names.get(c, c), n[c]) for c in piv.columns],
                  fontsize=9, color=INK)
    ax.set_yticks(range(piv.shape[0]), [FULL[m] for m in piv.index], color=INK)
    ax.set_xticks(np.arange(-0.5, piv.shape[1]), minor=True)
    ax.set_yticks(np.arange(-0.5, piv.shape[0]), minor=True)
    ax.grid(False)
    ax.grid(which="minor", color="white", linewidth=2)
    ax.tick_params(which="both", length=0)
    ax.spines[:].set_visible(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.035, pad=0.02)
    cb.set_label("Recall (share caught)")
    cb.outline.set_visible(False)
    ax.set_title("Share of each attack type caught (n = test windows)")
    save(fig, res, "scenario_recall_heatmap.png")


def fig_ablation(abl, res):
    heads = {"reference": "Nothing changed", "drop base model": "One model removed from EnsA-equal",
             "drop feature group": "One feature group removed", "window size": "Different window size"}
    fig, ax = plt.subplots(figsize=(8.8, 7.6))
    y, ticks, labels, seen = 0.0, [], [], []
    for kind, head in heads.items():
        part = abl[abl["ablation"] == kind]
        ax.text(0.005, y, head, fontweight="bold", fontsize=10, va="center")
        y += 0.95
        for change, g in part.groupby("change", sort=False):
            y0 = y
            for _, r in g.iterrows():
                if r["model"] not in seen:
                    seen.append(r["model"])
                ax.barh(y, r["f1_mean"], height=0.8, color=STYLE[r["model"]][0], xerr=r["f1_std"] or None,
                        capsize=2.5, error_kw={"elinewidth": 1.1, "ecolor": INK})
                ax.text(r["f1_mean"] + r["f1_std"] + 0.012, y, "%.3f" % r["f1_mean"], va="center", fontsize=9)
                y += 0.88
            ticks.append((y0 + y - 0.88) / 2)
            labels.append(change.replace("EnsA-equal without", "without"))
            y += 0.28
        y += 0.25
    ax.set_yticks(ticks, labels, color=INK, fontsize=9.5)
    ax.tick_params(axis="y", length=0)
    ax.set_ylim(y - 0.2, -0.7)
    ax.set_xlim(0, 1.06)
    ax.set_xlabel("Test F1 (mean, bar = 1 std over seeds)")
    ax.set_title("What happens to F1 when one thing is changed", pad=30)
    ax.legend(handles=[Patch(facecolor=STYLE[m][0], label=FULL[m]) for m in seen], fontsize=9.5,
              loc="lower left", bbox_to_anchor=(0, 1.0), ncol=3, frameon=False, borderaxespad=0.2)
    ax.grid(axis="y", visible=False)
    save(fig, res, "ablation.png")


def draw_all(res):
    fig_pr(res)
    fig_f1(pd.read_csv(os.path.join(res, "metrics.csv")), res)
    fig_seeds(pd.read_csv(os.path.join(res, "metrics_per_seed.csv")), res)
    fig_heatmap(pd.read_csv(os.path.join(res, "per_scenario.csv")), res)
    fig_ablation(pd.read_csv(os.path.join(res, "ablation.csv")), res)


def git_info():
    def run(*a):
        try:
            return subprocess.run(["git", "-C", ROOT] + list(a), capture_output=True, text=True,
                                  check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None
    # "dirty" = tracked code changed outside ml/results/ (the results this run is writing do not count,
    # nor do untracked files such as ml/data/ or store/)
    status = run("status", "--porcelain", "--untracked-files=no", "--", ".", ":(exclude)ml/results")
    return {"commit": run("rev-parse", "HEAD"), "dirty": status is None or bool(status)}


def fmt(m, s, d=3):
    return ("%." + str(d) + "f ± %." + str(d) + "f") % (m, s)


def answer(stats, metrics):
    e, i = stats["best_ensemble"], stats["best_individual"]
    mi = metrics.set_index("model")
    fe, fi = mi.loc[e, "f1_mean"], mi.loc[i, "f1_mean"]
    pe, pi = mi.loc[e, "pr_auc_mean"], mi.loc[i, "pr_auc_mean"]
    p = stats.get("paired_t_p")
    lo, hi = stats["bootstrap_f1_diff_ci95"]
    mc_sig = sum(1 for r in stats["mcnemar"] if r["p"] < 0.05)
    n = len(stats["mcnemar"])
    if e == i or np.isclose(fe, fi):
        verdict = "No: on this data the best ensemble performs the same as the best individual model."
    elif fe > fi and lo > 0 and (p is not None and p < 0.05):
        verdict = "Yes, on this simulated data the best ensemble detects abnormal behaviour better than " \
                  "the best individual model, and the difference is larger than the run-to-run noise."
    elif fe > fi:
        verdict = "Only weakly: the best ensemble scores a little higher than the best individual model, " \
                  "but the difference is not clearly larger than the noise, so we cannot claim it is better."
    else:
        verdict = "No: the best individual model scored at least as well as the best ensemble."
    top = mi["f1_mean"].idxmax()
    top_note = (" For transparency: looking at the test scores directly (not used for any choice), the "
                "highest mean F1 of all models was %s (%.3f)." % (top, mi.loc[top, "f1_mean"]))
    return (
        "%s The two models were chosen on the validation set (not the test set): best individual = %s, "
        "best ensemble = %s. On the test set (unseen users, days 16-21) %s reached F1 %s and PR-AUC %.3f; "
        "%s reached F1 %s and PR-AUC %.3f (mean ± std over %d seeds). The paired t-test across seeds gives "
        "p = %s; the 95%% bootstrap interval for the F1 difference (ensemble − individual, first seed) is "
        "[%.3f, %.3f]; McNemar's test was significant (p < 0.05) for %d of %d seeds. These are results on "
        "simulated users, with a small test set, so they show whether the idea works under controlled "
        "conditions, not how it would perform on a real system.%s"
        % (verdict, i, e, e, fmt(fe, mi.loc[e, "f1_std"]), pe, i, fmt(fi, mi.loc[i, "f1_std"]), pi, n,
           "n/a" if p is None else "%.3g" % p, lo, hi, mc_sig, n, top_note))


def md_table(df, cols, heads):
    out = ["| " + " | ".join(heads) + " |", "|" + "---|" * len(heads)]
    for _, r in df.iterrows():
        out.append("| " + " | ".join(str(c(r)) if callable(c) else str(r[c]) for c in cols) + " |")
    return "\n".join(out)


def write_results(data, res, timings, small):
    metrics = pd.read_csv(os.path.join(res, "metrics.csv"))
    per = pd.read_csv(os.path.join(res, "per_scenario.csv"))
    abl = pd.read_csv(os.path.join(res, "ablation.csv"))
    stats = json.load(open(os.path.join(res, "stats.json")))
    sim = json.load(open(os.path.join(data, "sim_summary.json")))
    feat = json.load(open(os.path.join(data, "features_timing.json")))
    run = stats["run"]
    info = json.load(open(os.path.join(res, "run_info.json")))

    L = ["# Part B results (auto-generated by ml/figures.py - do not edit by hand)", ""]
    L.append("Mode: **%s**. Generated %s. Git commit `%s`%s." % (
        "small (test run)" if small else "full", time.strftime("%Y-%m-%d %H:%M"),
        (info["git"]["commit"] or "?")[:10], " (uncommitted changes present)" if info["git"]["dirty"] else ""))
    L += ["", "## Research question", "",
          "Does a hybrid ensemble detect abnormal read/write behaviour better than its individual models?",
          "", "**Answer.** " + answer(stats, metrics), ""]

    L += ["## Data", "",
          "- Simulator: %d users, %d days, %d events through the real `build/sefs` CLI in %.0f s "
          "(%d worker processes, %.0f events/s); %d attack episodes %s." % (
              sim["n_users"], sim["n_days"], sim["events"], sim["execute_seconds"], sim["workers"],
              sim["events_per_second"], sim["attack_episodes"],
              json.dumps(sim["episodes_per_scenario"]).replace('"', "")),
          "- Features: %d active 60 s windows, %d labelled attack (%.2f %%); feature time %.1f ms per "
          "1000 windows." % (feat["windows"], feat["attack_windows"],
                             100 * feat["attack_windows"] / feat["windows"],
                             1000 * 1000 * feat["seconds"] / feat["windows"]),
          "- Split (no user in two groups): fit %d users / %d windows (%d attack), validation %d users / "
          "%d windows (%d attack) on days 1-14; test %d users / %d windows (%d attack) on days 16-21; "
          "day 15 is a gap." % (run["split_sizes"]["fit"], run["windows"]["fit"], run["attack_windows"]["fit"],
                                run["split_sizes"]["val"], run["windows"]["val"], run["attack_windows"]["val"],
                                run["split_sizes"]["test"], run["windows"]["test"],
                                run["attack_windows"]["test"]),
          "- Attack share of active windows, per evaluation set: " + ", ".join(
              "%s %.1f %%" % (k, 100.0 * run["attack_windows"][k] / run["windows"][k])
              for k in ("fit", "val", "test")) + " (target 2-5 %; the test set is above 5 % because every "
          "scenario must appear in it at least a minimum number of times).",
          "- Seeds: %s (%d trees per forest/boosting model)%s." % (
              run["seeds"], run["n_trees"], "; small mode uses fewer seeds and trees" if small else ""),
          ""]

    L += ["## Test-set metrics (mean ± std over seeds)", "",
          "Thresholds were chosen on the validation set (max F1) and frozen before the test set was scored.",
          "",
          md_table(metrics, ["model",
                             lambda r: fmt(r.precision_mean, r.precision_std),
                             lambda r: fmt(r.recall_mean, r.recall_std),
                             lambda r: fmt(r.f1_mean, r.f1_std),
                             lambda r: fmt(r.pr_auc_mean, r.pr_auc_std),
                             lambda r: "%.1f" % r.false_alarms_per_1000_mean,
                             lambda r: "%.3f" % r.val_f1_mean,
                             lambda r: "%.2f" % r.train_s_mean,
                             lambda r: "%.2f" % r.infer_ms_per_1000_mean],
                   ["Model", "Precision", "Recall", "F1", "PR-AUC", "False alarms / 1000 benign",
                    "Validation F1", "Train s", "Inference ms / 1000 windows"]),
          "", "![F1](f1_bars.png)", "", "![F1 per seed](f1_per_seed.png)", "", "![PR curves](pr_curves.png)", ""]

    L += ["## Ensemble vs best individual model", "",
          "- Best individual (by validation F1): **%s**; best ensemble: **%s**." % (
              stats["best_individual"], stats["best_ensemble"]),
          "- Test F1 per seed: ensemble %s; individual %s." % (
              ", ".join("%.3f" % v for v in stats["f1_ensemble"]),
              ", ".join("%.3f" % v for v in stats["f1_individual"])),
          "- Paired t-test p = %s; Wilcoxon signed-rank p = %s (with %d seeds the smallest possible "
          "two-sided Wilcoxon p is %.4f, so it is weak evidence either way). Note: the seeds change only the "
          "models' randomness, not the data, so this test measures training noise." % (
              "n/a" if stats["paired_t_p"] is None else "%.3g" % stats["paired_t_p"],
              "n/a" if stats["wilcoxon_p"] is None else "%.3g" % stats["wilcoxon_p"],
              len(stats["seeds"]), 2 / 2 ** len(stats["seeds"])),
          "- 95 %% paired bootstrap interval of the F1 difference over test windows (first seed): "
          "[%.3f, %.3f]." % tuple(stats["bootstrap_f1_diff_ci95"]),
          "- McNemar (exact) per seed: " + "; ".join(
              "seed %d: ensemble-only correct %d, individual-only correct %d, p = %.3g" % (
                  r["seed"], r["ensemble_right_only"], r["individual_right_only"], r["p"])
              for r in stats["mcnemar"]) + ".", ""]
    ex = stats.get("extras_first_seed", {})
    if ex:
        L += ["- First seed: tuned soft-voting weights %s; stacking meta-learner coefficients %s; "
              "rule thresholds %s." % (
                  json.dumps({k: round(v, 2) for k, v in ex.get("ensA_weights", {}).items()}),
                  json.dumps({k: round(v, 2) for k, v in ex.get("stack_coef", {}).items()}),
                  json.dumps({k: (None if v is None else round(v, 3))
                              for k, v in ex.get("rule_thresholds", {}).items()})), ""]

    piv = per.pivot(index="model", columns="scenario", values="recall_mean").loc[MODELS]
    nwin = per.drop_duplicates("scenario").set_index("scenario")["test_windows"]
    L += ["## Recall per attack scenario (test, mean over seeds)", "",
          "| Model | " + " | ".join("%s (n=%d)" % (c, nwin[c]) for c in piv.columns) + " |",
          "|" + "---|" * (len(piv.columns) + 1)]
    for m, r in piv.iterrows():
        L.append("| %s | " % m + " | ".join("%.2f" % v for v in r) + " |")
    L += ["", "![Per-scenario recall](scenario_recall_heatmap.png)", ""]

    L += ["## Ablation (one change at a time)", "",
          md_table(abl, ["ablation", "change", "model", lambda r: fmt(r.f1_mean, r.f1_std),
                         lambda r: fmt(r.pr_auc_mean, r.pr_auc_std),
                         lambda r: "%+.3f" % r.delta_f1_vs_reference],
                   ["Ablation", "Change", "Model", "F1", "PR-AUC", "ΔF1 vs reference"]),
          "", "![Ablation](ablation.png)", ""]

    L += ["## Runtime and overhead", "",
          "- Pipeline steps (this run): " + ", ".join("%s %.1f s" % (k, v) for k, v in timings.items()) + ".",
          "- Logging overhead inside SEFS (measured in Phase 7, docs/ai_usage_log.md): +0.13 % per small "
          "write (17.750 vs 17.773 ms, 1000 writes each way; within noise, the time is dominated by PBKDF2).",
          "- Feature extraction: %.1f ms per 1000 windows; inference per model: see the table above "
          "(ensembles include their base models)." % (1000 * 1000 * feat["seconds"] / feat["windows"]),
          "", "## Limitations", "",
          "- Synthetic users and attacks: the attacks were designed by us, so detection may be easier than in "
          "a real system; real behaviour would be noisier.",
          "- Small test set (%d attack windows); some scenarios have only a few test windows, so their "
          "recall is coarse." % run["attack_windows"]["test"],
          "- One data split per run; repeated seeds vary only model randomness. The split is fixed by the "
          "seed; only master keys and pseudonyms differ between runs.",
          "- Window-size ablation: 30 s and 120 s windows are different units (more, smaller windows vs "
          "fewer, larger ones), so their F1 is not strictly comparable with the 60 s reference.",
          "- Windows are labelled attack if they overlap an attack interval; the victim's own activity during "
          "an episode was removed by the simulator so labels describe attacker behaviour.", ""]
    with open(os.path.join(res, "RESULTS.md"), "w") as fh:
        fh.write("\n".join(L))


def main():
    ap = argparse.ArgumentParser(description="Figures, run_info.json and RESULTS.md")
    ap.add_argument("--data", default=os.path.join(ROOT, "ml", "data"))
    ap.add_argument("--results", default=os.path.join(ROOT, "ml", "results"))
    ap.add_argument("--small", action="store_true")
    ap.add_argument("--charts-only", action="store_true", help="only redraw the charts from --results")
    a = ap.parse_args()
    t0 = time.time()
    if a.charts_only:
        draw_all(a.results)
        print("charts redrawn in %s" % a.results)
        return
    # the scores behind the PR curves hold no user or file names: keep a copy with the results
    shutil.copyfile(os.path.join(a.data, SCORES), os.path.join(a.results, SCORES))
    draw_all(a.results)

    tpath = os.path.join(a.data, "timings.json")
    timings = json.load(open(tpath)) if os.path.exists(tpath) else {}
    timings["figures+report"] = round(time.time() - t0, 1)
    sim = json.load(open(os.path.join(a.data, "sim_summary.json")))
    stats = json.load(open(os.path.join(a.results, "stats.json")))
    versions = {}
    for p in PACKAGES:
        try:
            versions[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            versions[p] = None
    info = dict(
        mode="small" if a.small else "full", generated=time.strftime("%Y-%m-%dT%H:%M:%S"),
        git=git_info(), python=sys.version.split()[0], platform=platform.platform(), packages=versions,
        seeds=dict(simulation=sim["seed"], user_split=stats["run"]["split_seed"],
                   models=stats["run"]["seeds"], bootstrap=0),
        simulation={k: sim[k] for k in ("n_users", "n_days", "events", "attack_episodes",
                                        "episodes_per_scenario", "workers", "execute_seconds",
                                        "events_per_second", "unexpected_failures",
                                        "planned_partition_stats")},
        evaluation=stats["run"], step_seconds=timings,
        total_seconds=round(sum(v for v in timings.values()), 1),
        note="Passwords for simulated users are random per run and never stored; names are pseudonymised. "
             "The master key is generated at run time (not seeded, by project rule). The user split is "
             "made on the simulator's user index with the simulation seed, so the split is fixed by the "
             "seed; only master keys and pseudonyms differ between runs.")
    with open(os.path.join(a.results, "run_info.json"), "w") as fh:
        json.dump(info, fh, indent=2)
    write_results(a.data, a.results, timings, a.small)
    print("figures and RESULTS.md written to %s (%.1f s)" % (a.results, time.time() - t0), flush=True)


if __name__ == "__main__":
    main()
