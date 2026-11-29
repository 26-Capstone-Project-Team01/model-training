"""Summaries for the 10-seed stability run (reads stage A/B outputs only; no training, no threshold change).

Pre-registered criteria: experiments/d08_plans/SEED10_PLAN.md. Test 684 has been used repeatedly in earlier D08 work: development evaluation.
Outputs
  metrics_summary.csv        per set x model x target: mean, sd, min, median, max over 10 seeds (Recall, FPR, benign/HB FPR, Macro, PR-AUC ...)
  target_compliance.csv      per set x model x target: seeds with actual FPR <= target; seeds with Recall >= 0.90 AND FPR <= target; HB FPR <= 3x target
  paired_a_vs_b.csv          per seed x set x target: B - A differences; McNemar exact test on the SAME evaluation sample per seed
                             (malicious rows: detection; normal rows: false positive). Seeds are never pooled into one test.
  direction_consistency.csv  how many of the 10 seeds show the same direction as the two-seed conclusions (technical reference only)
  campaign_recall_summary.csv, mastra_rspack_by_seed.csv, c1_bias_by_seed.csv, existing_seed_rank.csv, summary.json
All CSV inputs are read with float_precision="round_trip" (target_fpr written with %.17g must compare equal to 0.01/0.03/0.05).
Usage: python -I -B analyze_seed10.py --ws <d08_recovery> --run <stage A> --eval <stage B> --out <dir>
"""
from __future__ import annotations
import argparse, json
from math import comb
from pathlib import Path
import numpy as np, pandas as pd

KEY = ["package", "old_version", "new_version"]
MET = ["recall", "fpr_all_normal", "fpr_benign", "fpr_hard_benign", "macro_campaign_recall", "macro_payload_within_campaign", "PR_AUC", "ROC_AUC", "precision", "f1"]
A, B = "A_full28_noObfNew", "B_no_interval27"


def mcnemar_exact(b01, b10):
    n = b01 + b10
    if n == 0: return 1.0
    k = min(b01, b10); p = 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, p)


def main():
    ap = argparse.ArgumentParser()
    for k in ("ws", "run", "eval", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    a = ap.parse_args(); out = a.out; out.mkdir(parents=True, exist_ok=True)
    lock = json.loads((a.run / "lock.json").read_text()); seeds = lock["cal_seeds"]; old = lock["cal_seeds_existing"]
    M = pd.read_csv(a.eval / "metrics_by_seed.csv", float_precision="round_trip")
    M = M[M.set.isin(["validation_G2g_CV", "test684", "test684_excl_mastra"])]
    S = {"seeds": seeds, "test_note": "Test 684 was used repeatedly in earlier D08 work; all Test numbers are development evaluations."}
    # 1. distribution
    g = M.groupby(["set", "model", "target_fpr"])[MET]
    summ = pd.concat({"mean": g.mean(), "sd": g.std(ddof=1), "min": g.min(), "median": g.median(), "max": g.max()}, axis=1)
    summ.columns = [f"{m}_{s}" for s, m in summ.columns]; summ.reset_index().to_csv(out / "metrics_summary.csv", index=False, lineterminator="\n")
    # 2. compliance
    M["fpr_ok"] = M.fpr_all_normal <= M.target_fpr + 1e-12
    M["recall90_and_fpr_ok"] = (M.recall >= 0.90) & M.fpr_ok
    M["hb_le_3x"] = M.fpr_hard_benign <= 3 * M.target_fpr + 1e-12
    C = M.groupby(["set", "model", "target_fpr"]).agg(seeds=("cal_seed", "nunique"), fpr_le_target=("fpr_ok", "sum"),
                                                      recall_ge_90_and_fpr_le_target=("recall90_and_fpr_ok", "sum"), hb_fpr_le_3x_target=("hb_le_3x", "sum")).reset_index()
    C.to_csv(out / "target_compliance.csv", index=False, lineterminator="\n")
    # 3. paired A vs B per seed (same evaluation sample), McNemar per seed
    TH = pd.DataFrame(json.loads((a.run / "thresholds.json").read_text()))
    sc = pd.read_csv(a.run / "scores_dev.csv", float_precision="round_trip"); dev = pd.read_csv(a.run / "dev_rows.csv", keep_default_na=False)
    V = sc[sc.stage == "validation"].merge(dev[["row_id", "class"]], on="row_id").merge(TH[TH.stage == "cv"][["cal_seed", "fold", "model", "target_fpr", "threshold"]], on=["cal_seed", "fold", "model"])
    V["flag"] = V.score >= V.threshold
    ts = pd.read_csv(a.eval / "test_scores.csv", dtype={"old_version": str, "new_version": str}, keep_default_na=False, float_precision="round_trip")
    ts["score"] = ts.score.astype(float)
    T = ts.merge(TH[TH.stage == "final"][["cal_seed", "model", "target_fpr", "threshold"]], on=["cal_seed", "model"]); T["flag"] = T.score >= T.threshold
    T["row_key"] = T[KEY].agg("|".join, axis=1); V["row_key"] = V.row_id.astype(str)
    rows = []
    for setname, D in (("validation_G2g_CV", V), ("test684", T)):
        for (sd, t), g2 in D.groupby(["cal_seed", "target_fpr"]):
            p = g2.pivot_table(index=["row_key", "class"], columns="model", values="flag", aggfunc="first").reset_index()
            mal = p["class"] == "malicious"
            for part, mask, good in (("malicious_detection", mal, True), ("normal_false_positive", ~mal, True)):
                x, y = p.loc[mask, A].astype(bool), p.loc[mask, B].astype(bool)
                a_only, b_only = int((x & ~y).sum()), int((~x & y).sum())
                rows.append({"set": setname, "cal_seed": sd, "target_fpr": t, "part": part, "n": int(mask.sum()), "A_flagged": int(x.sum()), "B_flagged": int(y.sum()),
                             "A_only": a_only, "B_only": b_only, "mcnemar_exact_p": mcnemar_exact(a_only, b_only)})
    P = pd.DataFrame(rows); P.to_csv(out / "paired_a_vs_b.csv", index=False, lineterminator="\n")
    # 4. direction consistency vs two-seed conclusions (technical reference, not significance)
    W = M.pivot_table(index=["set", "cal_seed", "target_fpr"], columns="model", values=["recall", "fpr_all_normal", "fpr_hard_benign", "macro_campaign_recall"]).reset_index()
    dc = []
    for (st, t), g3 in W.groupby(["set", "target_fpr"]):
        for met, sign in (("recall", "A>B"), ("fpr_all_normal", "B<A"), ("fpr_hard_benign", "B<A"), ("macro_campaign_recall", "A>B")):
            d = g3[(met, B)] - g3[(met, A)]
            ref = d[g3.cal_seed.isin(old)]
            dc.append({"set": st, "target_fpr": t, "metric": met, "B_minus_A_mean": float(d.mean()), "B_minus_A_min": float(d.min()), "B_minus_A_max": float(d.max()),
                       "seeds_B_gt_A": int((d > 1e-12).sum()), "seeds_B_lt_A": int((d < -1e-12).sum()), "seeds_equal": int((d.abs() <= 1e-12).sum()),
                       "two_seed_direction": ("B>A" if (ref > 1e-12).all() else "B<A" if (ref < -1e-12).all() else "mixed/equal")})
    DC = pd.DataFrame(dc)
    DC["seeds_same_direction_as_two_seed"] = np.where(DC.two_seed_direction == "B>A", DC.seeds_B_gt_A, np.where(DC.two_seed_direction == "B<A", DC.seeds_B_lt_A, np.nan))
    DC["reference_8_of_10"] = np.where(DC.seeds_same_direction_as_two_seed >= 8, "consistent(ref)", np.where(DC.two_seed_direction == "mixed/equal", "n/a", "seed-dependent(ref)"))
    DC.to_csv(out / "direction_consistency.csv", index=False, lineterminator="\n")
    # 5. campaign recall
    CR = pd.read_csv(a.eval / "campaign_recall.csv", float_precision="round_trip")
    cs = CR.groupby(["set", "model", "target_fpr", "splitGroup"]).agg(n=("n", "first"), recall_mean=("recall", "mean"), recall_sd=("recall", "std"),
                                                                       recall_min=("recall", "min"), recall_max=("recall", "max")).reset_index()
    cs.to_csv(out / "campaign_recall_summary.csv", index=False, lineterminator="\n")
    mr = pd.read_csv(a.eval / "mastra_rspack_pairs.csv", dtype={"old_version": str, "new_version": str}, keep_default_na=False, float_precision="round_trip")
    mrs = mr.groupby(["splitGroup", "js_changed", "model", "target_fpr", "cal_seed"]).agg(n=("detected", "size"), detected=("detected", "sum")).reset_index()
    mrs.to_csv(out / "mastra_rspack_by_seed.csv", index=False, lineterminator="\n")
    # 6. C1 bias (newDependencyCount=1, no JS change, installScriptAdded=0) per seed
    tr = pd.read_csv(a.ws / "inputs/train.csv", dtype=str, keep_default_na=False); te = pd.read_csv(a.ws / "test_input/test.csv", dtype=str, keep_default_na=False)
    sa = pd.read_csv(a.ws / "inputs/split_assignment.csv", dtype=str, keep_default_na=False)
    allr = pd.concat([tr, te]).merge(sa[KEY + ["class"]], on=KEY)
    c1 = allr[(allr.newDependencyCount == "1") & (allr.obfChangedFileCount == "0") & (allr.installScriptAdded == "False") & (allr["class"] != "malicious")]
    c1k = set(map(tuple, c1[KEY].values))
    devk = dev.assign(k=dev[KEY].apply(tuple, axis=1)); c1_ids = set(devk[devk.k.isin(c1k)].row_id)
    vb = V[V.row_id.isin(c1_ids)].groupby(["model", "cal_seed", "target_fpr"]).agg(n=("flag", "size"), flagged=("flag", "sum")).reset_index().assign(set="validation_G2g_CV")
    tb = T[T[KEY].apply(tuple, axis=1).isin(c1k)].groupby(["model", "cal_seed", "target_fpr"]).agg(n=("flag", "size"), flagged=("flag", "sum")).reset_index().assign(set="test684")
    CB = pd.concat([vb, tb], ignore_index=True); CB["rate"] = CB.flagged / CB.n
    CB.to_csv(out / "c1_bias_by_seed.csv", index=False, lineterminator="\n")
    # 7. rank of the two existing seeds within the 10 (1 = best)
    rk = []
    for (st, m, t), g4 in M.groupby(["set", "model", "target_fpr"]):
        for met, asc in (("recall", False), ("fpr_all_normal", True), ("fpr_hard_benign", True), ("macro_campaign_recall", False)):
            r = g4.set_index("cal_seed")[met].rank(ascending=asc, method="min")
            for sd in old: rk.append({"set": st, "model": m, "target_fpr": t, "metric": met, "cal_seed": sd, "rank_of_10": int(r[sd])})
    pd.DataFrame(rk).to_csv(out / "existing_seed_rank.csv", index=False, lineterminator="\n")
    S["c1_population"] = {"validation": int(len(c1_ids)), "test": int(len(c1k) - len(c1_ids))}
    (out / "summary.json").write_text(json.dumps(S, indent=1) + "\n")
    print(json.dumps(S, indent=1))


if __name__ == "__main__":
    main()
