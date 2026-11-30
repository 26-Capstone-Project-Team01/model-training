"""Candidate table (A/B x R0/R1/R2 x target 3%/5%) for the follow-up selection criteria (SELECTION_CRITERIA.md). Reads stored Validation results only; no training, no Test.
Inputs: d08_calibration_rules/results/metrics_by_seed.csv, d08_campaign_loss/results/campaign_by_seed.csv (round_trip).
Usage: python -I -B candidate_table.py --exp <model-training/experiments> --out <dir>"""
import argparse
from pathlib import Path
import pandas as pd

CANDS = [(m, r, t) for t in (0.03, 0.05) for m in ("A", "B") for r in ("R0", "R1", "R2")]   # 12 operating points


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--exp", type=Path, required=True); ap.add_argument("--out", type=Path, required=True); a = ap.parse_args()
    rd = lambda p: pd.read_csv(p, float_precision="round_trip")
    M = rd(a.exp / "d08_calibration_rules/results/metrics_by_seed.csv"); C = rd(a.exp / "d08_campaign_loss/results/campaign_by_seed.csv")
    rows, camp = [], []
    for m, r, T in CANDS:
        g = M[(M.model == m) & (M.rule == r) & (M.target_fpr == T)]; assert len(g) == 10
        c = C[(C.model == m) & (C.rule == r) & (C.target_fpr == T)]; cm = c[c.in_macro]
        z = cm.groupby("splitGroup").detected.apply(lambda s: int((s == 0).sum()))
        m12 = cm[cm.n > 1].groupby("cal_seed").recall.mean()
        rows.append({"candidate": f"{m}-{r}@{round(T*100)}%", "model": m, "rule": r, "target_fpr": T, "fpr_mean": g.fpr_all_normal.mean(), "fpr_max": g.fpr_all_normal.max(),
                     "seeds_fpr_le_3pct": int((g.fpr_all_normal <= 0.03 + 1e-12).sum()), "seeds_fpr_le_5pct": int((g.fpr_all_normal <= 0.05 + 1e-12).sum()),
                     "benign_fpr_mean": g.fpr_benign.mean(), "hb_fpr_mean": g.fpr_hard_benign.mean(), "hb_fpr_max": g.fpr_hard_benign.max(),
                     "recall_mean": g.recall.mean(), "recall_min": g.recall.min(), "recall_sd": g.recall.std(),
                     "macro14_mean": g.macro_campaign_recall.mean(), "macro14_min": g.macro_campaign_recall.min(), "macro14_sd": g.macro_campaign_recall.std(),
                     "macro12_n_gt1_mean": m12.mean(), "macro12_n_gt1_min": m12.min(), "macro12_n_gt1_sd": m12.std(),
                     "campaigns_zero_all_seeds": ";".join(z[z == 10].index), "campaigns_zero_some_seeds": ";".join(f"{k}({v})" for k, v in z[(z > 0) & (z < 10)].items()),
                     "c1_fp_mean": g.c1_fp.mean()})
        s = c.groupby("splitGroup").agg(n=("n", "first"), recall_mean=("recall", "mean"), recall_min=("recall", "min"), recall_sd=("recall", "std"),
                                         seeds_zero=("detected", lambda x: int((x == 0).sum()))).reset_index()
        camp.append(s.assign(candidate=f"{m}-{r}@{round(T*100)}%"))
    a.out.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(a.out / "candidates.csv", index=False, lineterminator="\n", float_format="%.17g")
    pd.concat(camp)[["candidate", "splitGroup", "n", "recall_mean", "recall_min", "recall_sd", "seeds_zero"]].to_csv(a.out / "candidates_by_campaign.csv", index=False, lineterminator="\n", float_format="%.17g")
    print(pd.DataFrame(rows).round(4).T.to_string())


if __name__ == "__main__":
    main()
