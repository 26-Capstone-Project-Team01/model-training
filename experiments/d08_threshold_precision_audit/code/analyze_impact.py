"""Impact of the threshold-precision defect on the 34-model comparison (reads verify_threshold_precision.py outputs only).

before = stage B as published (default-parsed scores/thresholds), after = exact scores + exact thresholds
(Test after = stored scores read exactly; for the 29 re-inferable models re-inference gives identical decisions).
The candidate-selection rule of the original comparison is not recorded, so rankings are reported under several criteria at FPR 3%
(two-seed means): Recall; Recall among models whose mean actual FPR <= target; HB FPR; Macro Campaign Recall.
Usage: python -I -B analyze_impact.py --verify <verify out dir>
"""
from __future__ import annotations
import argparse, json
from pathlib import Path
import numpy as np, pandas as pd

CAND = "full28_noObfNew|D06"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--verify", type=Path, required=True); a = ap.parse_args(); d = a.verify
    M = pd.read_csv(d / "metrics_before_after_by_seed.csv")
    M = M[M.variant.isin(["original_stageB", "corrected_stored_scores"]) | ((M.variant == "corrected_exact") & (M.set == "validation_G2f_CV"))]
    M["when"] = np.where(M.variant == "original_stageB", "before", "after")
    cols = ["recall", "fpr_all_normal", "fpr_hard_benign", "macro_campaign_recall", "TP", "FP", "hard_FP"]
    # per seed before/after
    w = M.pivot_table(index=["set", "model", "cal_seed", "target_fpr"], columns="when", values=cols)
    w.columns = [f"{c}_{x}" for c, x in w.columns]; w = w.reset_index()
    for c in cols: w[f"{c}_delta"] = w[f"{c}_after"] - w[f"{c}_before"]
    w.to_csv(d / "before_after_by_seed.csv", index=False, lineterminator="\n")
    mean = M.groupby(["set", "model", "target_fpr", "when"])[cols[:4]].mean().unstack("when")
    mean.columns = [f"{c}_{x}" for c, x in mean.columns]; mean = mean.reset_index()
    for c in cols[:4]: mean[f"{c}_delta"] = mean[f"{c}_after"] - mean[f"{c}_before"]
    mean.to_csv(d / "before_after_mean.csv", index=False, lineterminator="\n")
    out = {"changed_cells_by_seed": {s: {t: int((w[(w.set == s) & (w.target_fpr == t)][[f"{c}_delta" for c in ["TP", "FP", "hard_FP"]]].abs().sum(axis=1) > 0).sum())
                                         for t in sorted(w.target_fpr.unique())} for s in w.set.unique()},
           "max_abs_delta_mean": {s: {c: float(mean[mean.set == s][f"{c}_delta"].abs().max()) for c in cols[:4]} for s in mean.set.unique()},
           "fp_delta_range_by_seed": {s: [int(w[w.set == s].FP_delta.min()), int(w[w.set == s].FP_delta.max())] for s in w.set.unique()},
           "tp_delta_range_by_seed": {s: [int(w[w.set == s].TP_delta.min()), int(w[w.set == s].TP_delta.max())] for s in w.set.unique()}}
    # rankings at each target
    ranks = []
    for s in mean.set.unique():
        for t in sorted(mean.target_fpr.unique()):
            g = mean[(mean.set == s) & (mean.target_fpr == t)].set_index("model")
            for when in ("before", "after"):
                crit = {"recall": g[f"recall_{when}"].rank(ascending=False, method="min"),
                        "recall_fpr_within_target": g[f"recall_{when}"].where(g[f"fpr_all_normal_{when}"] <= t + 1e-12).rank(ascending=False, method="min"),
                        "hb_fpr_low": g[f"fpr_hard_benign_{when}"].rank(ascending=True, method="min"),
                        "macro_campaign": g[f"macro_campaign_recall_{when}"].rank(ascending=False, method="min")}
                for cname, r in crit.items():
                    for m, v in r.items(): ranks.append({"set": s, "target_fpr": t, "criterion": cname, "when": when, "model": m, "rank": v})
    RK = pd.DataFrame(ranks); RK.to_csv(d / "rankings_before_after.csv", index=False, lineterminator="\n")
    rk = RK.pivot_table(index=["set", "target_fpr", "criterion", "model"], columns="when", values="rank").reset_index()
    rk["changed"] = ~((rk.before == rk.after) | (rk.before.isna() & rk.after.isna()))
    out["rank_changes"] = {f"{s}|{t}|{c}": int(g.changed.sum()) for (s, t, c), g in rk.groupby(["set", "target_fpr", "criterion"])}
    c3 = rk[(rk.target_fpr == 0.03) & (rk.model == CAND)]
    out["candidate_rank_3pct"] = {f"{r.set}|{r.criterion}": {"before": None if pd.isna(r.before) else int(r.before), "after": None if pd.isna(r.after) else int(r.after)} for r in c3.itertuples()}
    top = {}
    for (s, c), g in rk[rk.target_fpr == 0.03].groupby(["set", "criterion"]):
        top[f"{s}|{c}"] = {w_: g.dropna(subset=[w_]).sort_values([w_, "model"]).head(5).model.tolist() for w_ in ("before", "after")}
    out["top5_3pct"] = top
    m3 = mean[mean.target_fpr == 0.03].set_index(["set", "model"])
    out["candidate_3pct_values"] = {s: {k: round(float(m3.loc[(s, CAND), k]), 6) for k in m3.columns if k not in ("target_fpr",)} for s in mean.set.unique()}
    (d / "impact_summary.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
