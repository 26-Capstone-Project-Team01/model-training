"""Why does the 28-feature model (A) exceed the target FPR? Read-only analysis of the stored 10-seed run (no training, no Test).

Inputs: experiments/d08_seed10_stability/stageA (scores_dev.csv, thresholds.json, cell_assignment.csv.gz, dev_rows.csv).
All score/threshold reads are exact (round_trip / JSON). Validation = G2g CV OOF; only CV cells are analysed (Test is not used).
Per CV cell (seed x fold x model x target):
  n_cal normals (always 368 = 320 benign + 48 HB), budget k = floor(n*t), threshold = nextafter(s_(k+1)) (PR #13 rule),
  exchangeable expectation of the out-of-sample FPR of this rule: E = (k+1)/(n+1) for continuous scores, lower with boundary ties,
  validation FPR (all normals / benign / HB), cal boundary ties, validation normals tied with the boundary,
  rank statistics: for each validation normal, u = (#cal normals >= score + 1)/(n+1); under exchangeability u ~ U(0,1).
Outputs: cells.csv, seed_pooled.csv, class_contribution.csv, score_quantiles.csv, summary.json
Usage: python -I -B analyze_fpr_overshoot.py --run <seed10 stageA> --out <dir>
"""
from __future__ import annotations
import argparse, gzip, json, math
from pathlib import Path
import numpy as np, pandas as pd

MODELS = {"A_full28_noObfNew": "A", "B_no_interval27": "B"}


def ks_2samp(x, y):
    x, y = np.sort(x), np.sort(y); z = np.concatenate([x, y])
    cx = np.searchsorted(x, z, "right") / len(x); cy = np.searchsorted(y, z, "right") / len(y)
    d = float(np.max(np.abs(cx - cy))); n = len(x) * len(y) / (len(x) + len(y))
    lam = (math.sqrt(n) + 0.12 + 0.11 / math.sqrt(n)) * d
    p = 2 * sum((-1) ** (j - 1) * math.exp(-2 * j * j * lam * lam) for j in range(1, 101))
    return d, float(min(max(p, 0.0), 1.0))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--run", type=Path, required=True); ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(); out = a.out; out.mkdir(parents=True, exist_ok=True)
    sc = pd.read_csv(a.run / "scores_dev.csv", float_precision="round_trip")
    sc = sc[sc.stage.isin(["calibration", "validation"])]
    dev = pd.read_csv(a.run / "dev_rows.csv", keep_default_na=False)[["row_id", "class"]]
    sc = sc.merge(dev, on="row_id"); sc = sc[sc["class"] != "malicious"]
    TH = pd.DataFrame(json.loads((a.run / "thresholds.json").read_text())); TH = TH[TH.stage == "cv"]
    rows, qrows, contrib = [], [], []
    for (sd, f, m), g in sc.groupby(["cal_seed", "fold", "model"]):
        cal = g[g.stage == "calibration"]; val = g[g.stage == "validation"]
        cs, vs = cal.score.to_numpy(), val.score.to_numpy(); n = len(cs)
        ks_d, ks_p = ks_2samp(cs, vs)
        u = (np.array([(cs >= s).sum() for s in vs]) + 1) / (n + 1)
        for t in (0.01, 0.03, 0.05):
            thr = float(TH[(TH.cal_seed == sd) & (TH.fold == f) & (TH.model == m) & (TH.target_fpr == t)].threshold.iloc[0])
            k = math.floor(n * t + 1e-12); bnd = float(np.nextafter(thr, -np.inf))
            ties_cal = int((cs == bnd).sum()); ties_val = int((vs == bnd).sum())
            cal_fp = int((cs >= thr).sum()); vfp = val.score >= thr
            rows.append({"cal_seed": sd, "fold": f, "model": MODELS[m], "target_fpr": t, "n_cal": n, "n_val": len(vs), "budget_k": k, "cal_fp": cal_fp,
                         "threshold": thr, "boundary_ties_cal": ties_cal, "boundary_ties_val": ties_val,
                         "expected_fpr_exchangeable": (cal_fp + 1) / (n + 1) if ties_cal <= 1 else (cal_fp + 1) / (n + 1),
                         "val_fp": int(vfp.sum()), "val_fpr": float(vfp.mean()),
                         "val_fp_benign": int((vfp & (val["class"] == "benign")).sum()), "val_fp_hb": int((vfp & (val["class"] == "hard_benign")).sum()),
                         "val_n_benign": int((val["class"] == "benign").sum()), "val_n_hb": int((val["class"] == "hard_benign").sum()),
                         "val_share_rank_le_t": float((u <= t).mean()), "ks_d": ks_d, "ks_p": ks_p})
        for cls in ("benign", "hard_benign"):
            for part, d in (("calibration", cal), ("validation", val)):
                x = d[d["class"] == cls].score.to_numpy()
                qrows.append({"cal_seed": sd, "fold": f, "model": MODELS[m], "class": cls, "stage": part, "n": len(x),
                              **{f"q{int(q*1000)/10:g}": float(np.quantile(x, q)) for q in (0.5, 0.9, 0.95, 0.97, 0.99)}})
    C = pd.DataFrame(rows); C.to_csv(out / "cells.csv", index=False, lineterminator="\n", float_format="%.17g")
    pd.DataFrame(qrows).to_csv(out / "score_quantiles.csv", index=False, lineterminator="\n", float_format="%.17g")
    P = C.groupby(["model", "target_fpr", "cal_seed"]).agg(val_fp=("val_fp", "sum"), n_val=("n_val", "sum"), expected=("expected_fpr_exchangeable", "mean"),
                                                            mean_log10_thr=("threshold", lambda s: float(np.log10(s).mean())), ks_p_min=("ks_p", "min"),
                                                            hb_fp=("val_fp_hb", "sum"), benign_fp=("val_fp_benign", "sum")).reset_index()
    P["val_fpr_pooled"] = P.val_fp / P.n_val; P["hb_share_of_fp"] = P.hb_fp / P.val_fp
    P.to_csv(out / "seed_pooled.csv", index=False, lineterminator="\n", float_format="%.17g")
    S = {}
    for (m, t), g in P.groupby(["model", "target_fpr"]):
        c = C[(C.model == m) & (C.target_fpr == t)]
        S[f"{m}|{t}"] = {"val_fpr_pooled_mean": round(float(g.val_fpr_pooled.mean()), 5), "val_fpr_pooled_range": [round(float(g.val_fpr_pooled.min()), 5), round(float(g.val_fpr_pooled.max()), 5)],
                         "seeds_above_target": int((g.val_fpr_pooled > t + 1e-12).sum()),
                         "expected_fpr_rule_mean": round(float(c.expected_fpr_exchangeable.mean()), 5),
                         "cells_above_target": int((c.val_fpr > t + 1e-12).sum()), "cells": len(c),
                         "cells_with_boundary_ties_gt1": int((c.boundary_ties_cal > 1).sum()), "mean_boundary_ties_cal": round(float(c.boundary_ties_cal.mean()), 2),
                         "hb_share_of_val_fp": round(float(g.hb_fp.sum() / g.val_fp.sum()), 4),
                         "val_fpr_benign": round(float(c.val_fp_benign.sum() / c.val_n_benign.sum()), 5), "val_fpr_hb": round(float(c.val_fp_hb.sum() / c.val_n_hb.sum()), 5),
                         "ks_cells_p_lt_0.05": int((c.ks_p < 0.05).sum()),
                         "corr_seed_threshold_vs_fpr": round(float(np.corrcoef(g.mean_log10_thr, g.val_fpr_pooled)[0, 1]), 3)}
    (out / "summary.json").write_text(json.dumps(S, indent=1) + "\n"); print(json.dumps(S, indent=1))


if __name__ == "__main__":
    main()
