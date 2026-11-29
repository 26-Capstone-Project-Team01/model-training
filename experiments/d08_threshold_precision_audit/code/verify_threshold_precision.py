"""Verify the threshold-precision defect of exp/d08-full-model-compare (stage A CSV -> stage B) without changing anything.

No training, no new thresholds from Test, no change to models / features / data assignment / calibration method.
Finding: the CSV text written by stage A is exact (pandas to_csv writes the shortest round-trip repr). Precision is lost when
stage B READS thresholds.csv and scores_dev.csv.gz with pandas read_csv's default C float parser, which is not correctly rounded
(off by a few ulp). Reading with float_precision="round_trip" recovers the exact stored values of thresholds AND scores, so every
model, including LR/MLP/B3|D08 whose pickles were not kept, can be re-evaluated exactly from stored outputs.
Steps
 1. final thresholds: lock.json vs thresholds.csv read by the default parser (as stage B) and read exactly.
 2. every CV/final cell: calibration FP with the default-parsed threshold on default-parsed scores (stage B situation) vs recorded cal_fp,
    and with exact threshold on exact scores (must equal recorded cal_fp).
 3. ORIGINAL metrics = default parser for scores and thresholds -> must reproduce stage B metrics_by_seed.csv.
 4. CORRECTED metrics = exact scores + exact thresholds (final thresholds must equal lock.json).
 5. Cross-check: 29 models (24 LightGBM + C5 x4 + B3|D06) re-inferred with the stored stage-A models must equal the exactly-read stored
    Test and final-calibration scores bit for bit (LR/MLP and so B3|D08 cannot be re-inferred: pickles not kept).
Usage: python -I -B verify_threshold_precision.py --ws <d08_recovery> --out <new dir>
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, sys
from pathlib import Path
import numpy as np, pandas as pd, lightgbm as lgb

KEEP = ["TP", "FP", "hard_FP", "recall", "fpr_all_normal", "fpr_hard_benign", "fpr_benign", "precision", "macro_campaign_recall", "K"]


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def ulps(a, b): return int(np.float64(a).view(np.int64) - np.float64(b).view(np.int64))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--ws", type=Path, required=True); ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(); ws = a.ws; out = a.out; out.mkdir(parents=True, exist_ok=False)
    R = load(ws / "run_m1m4.py", "run_m1m4"); snap = load(ws / "pr13_snapshot.py", "snap"); FT = load(ws / "final_g2f/final_train.py", "final_train")
    E = load(ws / "full_compare/eval_compare.py", "eval_compare")
    stA, stB = ws / "full_compare/stageA", ws / "full_compare/stageB"
    lock = json.loads((stA / "lock.json").read_text()); assert sha(stA / "lock.json") == (stA / "lock.sha256").read_text().split()[0]
    for n, h in lock["model_sha256"].items():
        if (stA / "models" / n).exists(): assert sha(stA / "models" / n) == h, n
    targets, seeds = lock["targets"], lock["cal_seeds"]
    TH = pd.read_csv(stA / "thresholds.csv"); THx = pd.read_csv(stA / "thresholds.csv", float_precision="round_trip")
    SC = pd.read_csv(stA / "scores_dev.csv.gz"); SCx = pd.read_csv(stA / "scores_dev.csv.gz", float_precision="round_trip")
    TSd = pd.read_csv(stB / "test_scores.csv.gz", dtype={"old_version": str, "new_version": str}, keep_default_na=False)
    TSx = pd.read_csv(stB / "test_scores.csv.gz", dtype={"old_version": str, "new_version": str}, keep_default_na=False, float_precision="round_trip")
    for T in (TSd, TSx): T["score"] = T.score.astype(float)
    dev = pd.read_csv(stA / "dev_rows.csv", keep_default_na=False); lab = dev.set_index("row_id")["class"]
    L = {(r["cal_seed"], r["model"], r["target_fpr"]): r["threshold"] for r in lock["thresholds_final"]}
    models = sorted({k[1] for k in L}); summary = {"n_models": len(models), "parsing": {}}
    summary["parsing"]["scores_dev_values_changed_by_default_parser"] = int((SC.score.to_numpy() != SCx.score.to_numpy()).sum())
    summary["parsing"]["scores_dev_values_total"] = len(SC)
    summary["parsing"]["test_scores_values_changed_by_default_parser"] = int((TSd.score.to_numpy() != TSx.score.to_numpy()).sum())
    summary["parsing"]["test_scores_values_total"] = len(TSd)
    summary["parsing"]["thresholds_changed_by_default_parser"] = int((TH.threshold.to_numpy() != THx.threshold.to_numpy()).sum())
    summary["parsing"]["thresholds_total"] = len(TH)

    # ---------- 1/2. thresholds and calibration FP per cell
    cells = []
    for i, (r, rx) in enumerate(zip(TH.itertuples(index=False), THx.itertuples(index=False))):
        st = "final_calibration" if r.stage == "final" else "calibration"
        sel = (SC.stage == st) & (SC.model == r.model) & (SC.cal_seed == r.cal_seed) & (SC.fold == r.fold)
        nm = (SC.row_id[sel].map(lab) != "malicious").to_numpy()
        d_sc, x_sc = SC.score[sel].to_numpy()[nm], SCx.score[sel].to_numpy()[nm]
        row = {"stage": r.stage, "model": r.model, "cal_seed": r.cal_seed, "fold": r.fold, "target_fpr": r.target_fpr, "cal_normal": r.cal_normal,
               "recorded_cal_fp": r.cal_fp, "threshold_default_parser": r.threshold, "threshold_exact": rx.threshold,
               "ulp_default_minus_exact": ulps(r.threshold, rx.threshold),
               "cal_fp_stageB_situation": int((d_sc >= r.threshold).sum()), "cal_fp_exact": int((x_sc >= rx.threshold).sum()),
               "boundary_ties_exact": int((x_sc == np.nextafter(rx.threshold, -np.inf)).sum())}
        if r.stage == "final": row["threshold_lock"] = L[(r.cal_seed, r.model, r.target_fpr)]
        cells.append(row)
    C = pd.DataFrame(cells)
    C["extra_cal_fp_stageB"] = C.cal_fp_stageB_situation - C.recorded_cal_fp
    C.to_csv(out / "threshold_cells.csv", index=False, lineterminator="\n", float_format="%.17g")
    F = C[C.stage == "final"].copy(); F["lost_precision"] = F.threshold_default_parser != F.threshold_lock
    lost = F[F.lost_precision]
    lost[["model", "cal_seed", "target_fpr", "threshold_lock", "threshold_default_parser", "ulp_default_minus_exact", "recorded_cal_fp",
          "cal_fp_stageB_situation", "extra_cal_fp_stageB", "boundary_ties_exact"]].sort_values(["model", "cal_seed", "target_fpr"]).to_csv(
        out / "final_thresholds_lost_precision.csv", index=False, lineterminator="\n", float_format="%.17g")
    summary["final_thresholds"] = {"total": len(F), "exact_read_equals_lock": int((F.threshold_exact == F.threshold_lock).sum()),
                                   "default_parser_differs_from_lock": int(F.lost_precision.sum()),
                                   "default_below_exact": int((F.ulp_default_minus_exact < 0).sum()), "default_above_exact": int((F.ulp_default_minus_exact > 0).sum()),
                                   "ulp_range": [int(F.ulp_default_minus_exact.min()), int(F.ulp_default_minus_exact.max())],
                                   "lost_by_target": {str(k): int(v) for k, v in lost.target_fpr.value_counts().sort_index().items()},
                                   "lost_by_seed": {str(k): int(v) for k, v in lost.cal_seed.value_counts().sort_index().items()},
                                   "cells_extra_cal_fp_stageB": int((F.extra_cal_fp_stageB > 0).sum()), "cells_fewer_cal_fp_stageB": int((F.extra_cal_fp_stageB < 0).sum()),
                                   "max_extra_cal_fp_stageB": int(F.extra_cal_fp_stageB.max())}
    CV = C[C.stage == "cv"]
    summary["cv_thresholds"] = {"total": len(CV), "default_parser_differs": int((CV.ulp_default_minus_exact != 0).sum()),
                                "cells_extra_cal_fp_stageB": int((CV.extra_cal_fp_stageB > 0).sum()), "cells_fewer_cal_fp_stageB": int((CV.extra_cal_fp_stageB < 0).sum()),
                                "max_extra_cal_fp_stageB": int(CV.extra_cal_fp_stageB.max())}
    summary["exact_reads_reproduce_recorded_cal_fp"] = {"cv": int((CV.cal_fp_exact == CV.recorded_cal_fp).sum()), "final": int((F.cal_fp_exact == F.recorded_cal_fp).sum())}

    # ---------- 3/4. metrics: original (default parser) vs corrected (exact)
    rows, camp = [], []
    for variant, S_, T_ in (("original_stageB", SC, TH), ("corrected_exact", SCx, THx)):
        V = S_[S_.stage == "validation"].merge(dev[["row_id", "class", "splitGroup", "P"]], on="row_id")
        th = T_.set_index(["stage", "model", "cal_seed", "fold", "target_fpr"]).threshold
        for (m, sd), g in V.groupby(["model", "cal_seed"]):
            for t in targets:
                d = g.score.to_numpy() - g.fold.map(lambda f: th[("cv", m, sd, f, t)]).to_numpy()
                mm, cc = E.metrics(g, d, 0.0)
                rows.append({"variant": variant, "set": "validation_G2f_CV", "model": m, "cal_seed": sd, "target_fpr": t, **{k: mm[k] for k in KEEP}})
                camp += [{"variant": variant, "set": "validation_G2f_CV", "model": m, "cal_seed": sd, "target_fpr": t, **c} for c in cc]
    for variant, T_, thsrc in (("original_stageB", TSd, TH), ("corrected_stored_scores", TSx, None)):
        th = TH.set_index(["stage", "model", "cal_seed", "fold", "target_fpr"]).threshold
        for (m, sd), g in T_.groupby(["model", "cal_seed"]):
            for t in targets:
                thr = th[("final", m, sd, -1, t)] if thsrc is not None else L[(sd, m, t)]
                mm, cc = E.metrics(g, g.score.to_numpy(), thr)
                rows.append({"variant": variant, "set": "test684", "model": m, "cal_seed": sd, "target_fpr": t, **{k: mm[k] for k in KEEP}})
                camp += [{"variant": variant, "set": "test684", "model": m, "cal_seed": sd, "target_fpr": t, **c} for c in cc]
    M = pd.DataFrame(rows); M.to_csv(out / "metrics_before_after_by_seed.csv", index=False, lineterminator="\n")
    pd.DataFrame(camp).to_csv(out / "campaign_recall_before_after.csv", index=False, lineterminator="\n")
    ref = pd.read_csv(stB / "metrics_by_seed.csv"); ref = ref[ref.set.isin(["validation_G2f_CV", "test684"])]
    o = M[M.variant == "original_stageB"].merge(ref, on=["set", "model", "cal_seed", "target_fpr"], suffixes=("", "_stageB"))
    summary["original_reproduces_stageB"] = {"rows": len(o), **{c: bool(np.array_equal(o[c].to_numpy(), o[f"{c}_stageB"].to_numpy())) for c in ["TP", "FP", "hard_FP"]},
                                             **{c: bool(np.allclose(o[c], o[f"{c}_stageB"], rtol=0, atol=1e-12, equal_nan=True))
                                                for c in ["recall", "fpr_all_normal", "fpr_hard_benign", "macro_campaign_recall"]}}

    # ---------- 5. re-inference cross-check (exactly-read stored scores == fresh inference)
    te = pd.read_csv(ws / "test_input/test.csv", dtype=str, keep_default_na=False); assert sha(ws / "test_input/test.csv") == E.TEST_SHA256
    sa = pd.read_csv(R.INP / "split_assignment.csv", dtype=str, keep_default_na=False); gr = pd.read_csv(R.INP / "malicious_pair_groups.csv", dtype=str, keep_default_na=False)
    te = te.merge(sa[R.KEY + ["class", "splitGroup", "split"]], on=R.KEY, how="left", validate="one_to_one")
    te = te.merge(gr[R.KEY + ["largestChangedJsSha1", "changedJsSetSha1", "addedDependencies", "addedInstallHooks"]], on=R.KEY, how="left").fillna("")
    feat = pd.read_csv(ws / "full_compare/extraction/results/features_x1x3d_d08.csv", dtype={"old_version": str, "new_version": str})
    S = lock["feature_sets"]; xcols = [c for c in feat.columns if c not in R.KEY + ["source", "extract_status", "error_stage", "split"]]
    Xt = te.copy()
    for c in sorted({c for v in S.values() for c in v}):
        if c in Xt.columns and c != "updateType": Xt[c] = pd.to_numeric(Xt[c].replace({"True": "1", "False": "0", "": np.nan}))
    Xt = Xt.merge(feat[feat.split == "test"][R.KEY + xcols], on=R.KEY, how="left", validate="one_to_one"); Xt["mtype"] = E.mtype(Xt)
    Xd, _, _ = FT.prepare(snap); Xd["updateInterval"] = pd.to_numeric(Xd.updateInterval.replace("", np.nan))
    fdev = pd.read_csv(ws / "full_compare/extraction/results/features_x1x3d_d08.csv", dtype={"old_version": str, "new_version": str}, keep_default_na=True)
    Xd = Xd.merge(fdev[fdev.split == "train"][R.KEY + xcols], on=R.KEY, how="left", validate="one_to_one")
    kt = Xt[R.KEY].agg("|".join, axis=1)
    checks, diffs, rows2, camp2 = {}, [], [], []
    for sd in seeds:
        cal = Xd[Xd.row_id.isin(pd.read_csv(stA / f"final_calibration_seed{sd}.csv").row_id)]
        sc, cs = {}, {}
        for fs, conds in lock["conditions"].items():
            for cond in conds:
                b = lgb.Booster(model_file=str(stA / "models" / f"{fs}__{cond}__seed{sd}.txt"))
                sc[f"{fs}|{cond}"] = b.predict(snap.feature_matrix(Xt, S[fs], "M_full"), num_threads=2)
                cs[f"{fs}|{cond}"] = b.predict(snap.feature_matrix(cal, S[fs], "M_full"), num_threads=2)
        for cond in ["D06", "D08", "M4", "M2-r"]:
            sc[f"C5|{cond}"] = np.where(Xt.mtype.to_numpy(), E.rank_vs(cs[f"gs24|{cond}"], sc[f"gs24|{cond}"]), E.rank_vs(cs[f"full35|{cond}"], sc[f"full35|{cond}"]))
        assert lock["b3_final_selection"][f"{sd}|D06"]["scale"] == "prob" and lock["b3_final_selection"][f"{sd}|D06"]["weights"] == [1.0, 0.0, 0.0]
        sc["B3|D06"] = sc["full35|D06"]
        for m, s in sc.items():
            g = TSx[(TSx.model == m) & (TSx.cal_seed == sd)]
            stored = g.set_index(g[R.KEY].agg("|".join, axis=1)).score.reindex(kt).to_numpy()
            dd = np.abs(s - stored); diffs.append({"model": m, "cal_seed": sd, "rows_differ": int((s != stored).sum()), "max_abs_diff": float(dd.max())})
            checks[f"test|{m}|{sd}"] = bool(np.array_equal(s, stored))
            g2 = g.set_index(g[R.KEY].agg("|".join, axis=1)).reindex(kt).reset_index(drop=True)
            for t in targets:
                thr = L[(sd, m, t)]
                mm, cc = E.metrics(g2, s, thr)
                rows2.append({"variant": "corrected_reinferred", "set": "test684", "model": m, "cal_seed": sd, "target_fpr": t, **{k: mm[k] for k in KEEP},
                              "decisions_differ_vs_stored": int(((s >= thr) != (stored >= thr)).sum())})
                camp2.extend({"variant": "corrected_reinferred", "set": "test684", "model": m, "cal_seed": sd, "target_fpr": t, **c} for c in cc)
        fc = SCx[(SCx.stage == "final_calibration") & (SCx.cal_seed == sd)]
        for m, s in cs.items():
            checks[f"final_cal|{m}|{sd}"] = bool(np.array_equal(s, fc[fc.model == m].set_index("row_id").score.reindex(cal.row_id).to_numpy()))
    pd.DataFrame(diffs).to_csv(out / "test_score_reinference_diff.csv", index=False, lineterminator="\n")
    R2 = pd.DataFrame(rows2)
    M = pd.concat([M, R2.drop(columns="decisions_differ_vs_stored")], ignore_index=True); M.to_csv(out / "metrics_before_after_by_seed.csv", index=False, lineterminator="\n")
    pd.concat([pd.DataFrame(camp), pd.DataFrame(camp2)]).to_csv(out / "campaign_recall_before_after.csv", index=False, lineterminator="\n")
    D = pd.DataFrame(diffs)
    summary["test_score_reinference"] = {"final_calibration_bitwise_equal": int(sum(v for k, v in checks.items() if k.startswith("final_cal"))),
                                         "final_calibration_checks": sum(1 for k in checks if k.startswith("final_cal")),
                                         "test_bitwise_equal_models": int(sum(v for k, v in checks.items() if k.startswith("test"))),
                                         "test_checks": sum(1 for k in checks if k.startswith("test")), "max_abs_diff": float(D.max_abs_diff.max()),
                                         "max_rows_differ": int(D.rows_differ.max()),
                                         "decision_changes_reinferred_vs_stored_any_target": int(R2.decisions_differ_vs_stored.sum())}
    summary["reinference_crosscheck"] = {"checks": len(checks), "passed": int(sum(checks.values())),
                                         "not_reinferable": ["full35_lr|D06", "full35_lr|D08", "full35_mlp|D06", "full35_mlp|D08", "B3|D08"]}
    (out / "summary.json").write_text(json.dumps(summary, indent=1, default=str) + "\n")
    print(json.dumps(summary, indent=1, default=str))


if __name__ == "__main__":
    main()
