"""Apply the fixed selection procedure (SELECTION_CRITERIA.md section 3, revision 3) to the Validation candidate table.

Reads results/candidates.csv and results/candidates_by_campaign.csv (stored Validation results only). Normal A-D results are not
an automatic criterion (section 3.4) and are not read here. Writes results/selection.json with every step and comparison.
Usage: python -I -B select_operating_point.py --res <d08_final_selection/results>
"""
import argparse, json
from pathlib import Path
import pandas as pd

TIE_MACRO, TIE_RECALL = 0.02, 0.003            # section 3.2
EXT_MACRO_GAIN, EXT_MAX_FPR, EXT_HB_GAIN = 0.05, 0.05, 0.05   # section 3.3
GENERIC = "individuals_case"


def rank(df):
    """section 3.2 order: Macro(14) (tie < 2pp of the leader) -> Recall (tie < 0.3pp of the leader) -> stability."""
    steps = []
    s = df[df.macro14_mean > df.macro14_mean.max() - TIE_MACRO + 1e-12]; steps.append({"macro14_tie_set": list(s.index)})
    s = s[s.recall_mean > s.recall_mean.max() - TIE_RECALL + 1e-12]; steps.append({"recall_tie_set": list(s.index)})
    s = s.sort_values(["recall_min", "macro14_min", "zero_campaign_seed_cells", "recall_sd"], ascending=[False, False, True, True])
    steps.append({"stability_order": list(s.index)})
    return s.index[0], steps


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--res", type=Path, required=True); a = ap.parse_args()
    rd = lambda p: pd.read_csv(p, float_precision="round_trip")
    C = rd(a.res / "candidates.csv").set_index("candidate"); B = rd(a.res / "candidates_by_campaign.csv")
    C["zero_campaign_seed_cells"] = B[B.splitGroup != GENERIC].groupby("candidate").seeds_zero.sum()
    assert len(C) == 12
    C["band"] = pd.cut(C.fpr_mean, [-1, 0.03 + 1e-12, 0.05 + 1e-12, 1], labels=["recommended", "extended", "over_5pct"])
    rec = C[C.band == "recommended"]; best, steps = rank(rec)
    b = C.loc[best]; ext = C[C.band == "extended"]; checks = {}
    for k, r in ext.iterrows():
        c = {"macro14_gain": r.macro14_mean - b.macro14_mean, "macro14_gain_ge_5pp": bool(r.macro14_mean - b.macro14_mean >= EXT_MACRO_GAIN - 1e-12),
             "macro12_gain": r.macro12_n_gt1_mean - b.macro12_n_gt1_mean, "macro12_improves": bool(r.macro12_n_gt1_mean > b.macro12_n_gt1_mean),
             "recall_gain": r.recall_mean - b.recall_mean, "recall_not_lower": bool(r.recall_mean >= b.recall_mean),
             "fpr_max": r.fpr_max, "fpr_max_le_5pct": bool(r.fpr_max <= EXT_MAX_FPR + 1e-12),
             "hb_fpr_gain": r.hb_fpr_mean - b.hb_fpr_mean, "hb_gain_lt_5pp": bool(r.hb_fpr_mean - b.hb_fpr_mean < EXT_HB_GAIN)}
        c["qualifies"] = all(v for kk, v in c.items() if isinstance(v, bool)); checks[k] = c
    q = [k for k, c in checks.items() if c["qualifies"]]
    if q: final, qsteps = rank(ext.loc[q])
    else: final, qsteps = best, []
    out = {"bands": C.band.astype(str).to_dict(), "recommended_band_ranking_steps": steps, "recommended_band_best": best,
           "extended_band_checks": checks, "extended_qualifying": q, "extended_ranking_steps": qsteps, "selected_operating_point": final,
           "zero_campaign_seed_cells": C.zero_campaign_seed_cells.to_dict()}
    (a.res / "selection.json").write_text(json.dumps(out, indent=1, default=float) + "\n"); print(json.dumps({k: out[k] for k in ("recommended_band_best", "extended_qualifying", "selected_operating_point")}, indent=1))
    print(json.dumps(steps, indent=1)); print(json.dumps(qsteps, indent=1))


if __name__ == "__main__":
    main()
