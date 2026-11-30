"""Compare calibration rules R0/R1/R2 on the stored 10-seed CV scores (pre-registered: ../PLAN.md). Validation only; Test not read.

No model is trained or loaded. Inputs (read-only): experiments/d08_seed10_stability/stageA scores_dev.csv (round_trip),
thresholds.json, dev_rows.csv; the D08 inputs for the C1 definition; eval_compare.metrics() for Macro Campaign Recall.
Rules (n = calibration normals of the cell, t = target): threshold = nextafter(s_(k+1), +inf) on the descending calibration
normal scores, decision score >= threshold (ties at the boundary negative, as PR #13 calibrate).
  R0 k = floor(n t); R1 k = max(floor(t (n+1)) - 1, 0); R2 k = largest k <= floor(n t) with BetaCDF(t; k+1, n-k) >= 0.9 (else 0).
Guards: R0 thresholds == stored CV thresholds (bitwise); every rule's thresholds, written to JSON and read back, reproduce the
calibration FP count of the cell.
Usage: python -I -B compare_rules.py --ws <d08_recovery> --run <seed10 stageA> --out <dir>
"""
from __future__ import annotations
import argparse, importlib.util, json, math, sys
from pathlib import Path
import numpy as np, pandas as pd
from scipy.stats import beta

KEY = ["package", "old_version", "new_version"]
TARGETS = (0.01, 0.03, 0.05)
MODELS = {"A_full28_noObfNew": "A", "B_no_interval27": "B"}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def k_rule(rule, n, t):
    k0 = math.floor(n * t + 1e-12)
    if rule == "R0": return k0
    if rule == "R1": return max(math.floor(t * (n + 1)) - 1, 0)
    ok = [k for k in range(k0 + 1) if beta.cdf(t, k + 1, n - k) >= 0.9]
    return max(ok) if ok else 0


def threshold_for(cal_scores, k):
    s = np.sort(cal_scores)[::-1]
    return float(np.nextafter(s[k], np.inf)) if k < len(s) else -np.inf


def main():
    ap = argparse.ArgumentParser()
    for x in ("ws", "run", "out"): ap.add_argument(f"--{x}", type=Path, required=True)
    a = ap.parse_args(); out = a.out; out.mkdir(parents=True, exist_ok=False)
    E = load(a.ws / "full_compare/eval_compare.py", "eval_compare")
    sc = pd.read_csv(a.run / "scores_dev.csv", float_precision="round_trip"); sc = sc[sc.stage.isin(["calibration", "validation"])]
    dev = pd.read_csv(a.run / "dev_rows.csv", keep_default_na=False)
    TH = pd.DataFrame(json.loads((a.run / "thresholds.json").read_text())); TH = TH[TH.stage == "cv"]
    lab = dev.set_index("row_id")["class"]
    thr_rows, cells = [], []
    for (sd, f, m), g in sc.groupby(["cal_seed", "fold", "model"]):
        cal = g[(g.stage == "calibration")]; cal_n = cal[cal.row_id.map(lab) != "malicious"].score.to_numpy(); assert len(cal_n) == len(cal)
        n = len(cal_n)
        for t in TARGETS:
            for rule in ("R0", "R1", "R2"):
                k = k_rule(rule, n, t); thr = threshold_for(cal_n, k); bnd = np.sort(cal_n)[::-1][k]
                thr_rows.append({"rule": rule, "cal_seed": int(sd), "fold": int(f), "model": m, "target_fpr": t, "n_cal": n, "k": k, "threshold": thr,
                                 "cal_fp": int((cal_n >= thr).sum()), "boundary_ties": int((cal_n == bnd).sum()),
                                 "expected_fpr_continuous": (k + 1) / (n + 1), "p_fpr_le_target": float(beta.cdf(t, k + 1, n - k))})
    T = pd.DataFrame(thr_rows)
    (out / "thresholds_rules.json").write_text(json.dumps(T.to_dict("records"), indent=0) + "\n")
    T.to_csv(out / "cells.csv", index=False, lineterminator="\n", float_format="%.17g")
    # guards
    G = {}
    r0 = T[T.rule == "R0"].merge(TH[["cal_seed", "fold", "model", "target_fpr", "threshold", "cal_fp"]], on=["cal_seed", "fold", "model", "target_fpr"], suffixes=("", "_stored"))
    G["R0_equals_stored_thresholds_bitwise"] = bool(len(r0) == len(TH) and np.array_equal(r0.threshold.to_numpy(), r0.threshold_stored.to_numpy()) and (r0.cal_fp == r0.cal_fp_stored).all())
    TJ = pd.DataFrame(json.loads((out / "thresholds_rules.json").read_text()))
    bad = 0
    for r in TJ.itertuples():
        g = sc[(sc.stage == "calibration") & (sc.cal_seed == r.cal_seed) & (sc.fold == r.fold) & (sc.model == r.model)]
        bad += int((g.score >= r.threshold).sum()) != r.cal_fp
    G["json_roundtrip_reproduces_cal_fp"] = bad == 0
    G["csv_roundtrip_equals_json"] = bool(np.array_equal(pd.read_csv(out / "cells.csv", float_precision="round_trip").threshold.to_numpy(), TJ.threshold.to_numpy()))
    (out / "guards.json").write_text(json.dumps(G, indent=1) + "\n"); assert all(G.values()), G
    # validation metrics
    V = sc[sc.stage == "validation"].merge(dev[["row_id", "class", "splitGroup", "P"] + KEY], on="row_id")
    # C1 (newDependencyCount=1, no JS change, installScriptAdded=0) normals
    tr = pd.read_csv(a.ws / "inputs/train.csv", dtype=str, keep_default_na=False)
    c1k = set(map(tuple, tr[(tr.newDependencyCount == "1") & (tr.obfChangedFileCount == "0") & (tr.installScriptAdded == "False")][KEY].values))
    V["c1_normal"] = V[KEY].apply(tuple, axis=1).isin(c1k) & (V["class"] != "malicious")
    rows = []
    for (sd, m), g in V.groupby(["cal_seed", "model"]):
        for t in TARGETS:
            for rule in ("R0", "R1", "R2"):
                th = T[(T.rule == rule) & (T.cal_seed == sd) & (T.model == m) & (T.target_fpr == t)].set_index("fold").threshold
                d = g.score.to_numpy() - g.fold.map(th).to_numpy()
                mm, _ = E.metrics(g, d, 0.0); flag = d >= 0
                rows.append({"rule": rule, "model": MODELS[m], "cal_seed": int(sd), "target_fpr": t, **{k: mm[k] for k in ("TP", "FP", "hard_FP", "recall", "fpr_all_normal", "fpr_benign",
                             "fpr_hard_benign", "macro_campaign_recall", "precision", "K")},
                             "c1_n": int(g.c1_normal.sum()), "c1_fp": int((flag & g.c1_normal.to_numpy()).sum())})
    M = pd.DataFrame(rows); M.to_csv(out / "metrics_by_seed.csv", index=False, lineterminator="\n", float_format="%.17g")
    M["fpr_ok"] = M.fpr_all_normal <= M.target_fpr + 1e-12; M["both_ok"] = M.fpr_ok & (M.recall >= 0.90)
    base = M[M.rule == "R0"].set_index(["model", "cal_seed", "target_fpr"]).recall
    M["recall_change_vs_R0"] = M.recall - M.set_index(["model", "cal_seed", "target_fpr"]).index.map(base).to_numpy()
    agg = M.groupby(["model", "target_fpr", "rule"]).agg(
        recall_mean=("recall", "mean"), recall_sd=("recall", "std"), recall_min=("recall", "min"), recall_max=("recall", "max"),
        fpr_mean=("fpr_all_normal", "mean"), fpr_sd=("fpr_all_normal", "std"), fpr_min=("fpr_all_normal", "min"), fpr_max=("fpr_all_normal", "max"),
        hb_fpr_mean=("fpr_hard_benign", "mean"), hb_fpr_min=("fpr_hard_benign", "min"), hb_fpr_max=("fpr_hard_benign", "max"),
        benign_fpr_mean=("fpr_benign", "mean"), macro_mean=("macro_campaign_recall", "mean"), macro_min=("macro_campaign_recall", "min"), macro_max=("macro_campaign_recall", "max"),
        c1_fp_mean=("c1_fp", "mean"), c1_fp_min=("c1_fp", "min"), c1_fp_max=("c1_fp", "max"),
        seeds_fpr_le_target=("fpr_ok", "sum"), seeds_recall90_and_fpr_le_target=("both_ok", "sum"),
        recall_change_vs_R0_mean=("recall_change_vs_R0", "mean"), recall_change_vs_R0_min=("recall_change_vs_R0", "min")).reset_index()
    agg.to_csv(out / "summary.csv", index=False, lineterminator="\n", float_format="%.17g")
    c1 = M.pivot_table(index=["model", "target_fpr", "rule"], columns="cal_seed", values="c1_fp").reset_index(); c1.to_csv(out / "c1_by_seed.csv", index=False, lineterminator="\n")
    crit = agg[agg.target_fpr == 0.03][["model", "rule", "recall_change_vs_R0_mean", "seeds_fpr_le_target"]].copy()
    crit["loss_le_1pp"] = crit.recall_change_vs_R0_mean >= -0.01 - 1e-12; crit["fpr_ok_ge_8"] = crit.seeds_fpr_le_target >= 8
    crit["technical_candidate"] = crit.loss_le_1pp & crit.fpr_ok_ge_8
    crit.to_csv(out / "criteria.csv", index=False, lineterminator="\n", float_format="%.17g")
    print(json.dumps(G)); print(crit.to_string(index=False))


if __name__ == "__main__":
    main()
