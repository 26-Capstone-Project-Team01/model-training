"""Campaign-level detection loss of calibration rules R0/R1/R2 (Validation only, stored scores; Test not read, no training).

Inputs (read-only): d08_seed10_stability/stageA/{scores_dev.csv (round_trip), dev_rows.csv},
d08_calibration_rules/results/{thresholds_rules.json, metrics_by_seed.csv}, full_compare/eval_compare.py (metrics()).
Outputs: per-campaign x model x rule x target x seed detection; macro-drop decomposition; lost campaigns; score position of
malicious pairs relative to the R0/R2 thresholds; a descriptive k-sweep (same threshold construction, k = 0..25) used only to
compare A and B at similar realised Validation FPR. The sweep is NOT a threshold choice (it is read off Validation).
Usage: python -I -B analyze_campaign_loss.py --ws <d08_recovery> --run <seed10 stageA> --rules <calibration_rules/results> --out <dir>
"""
from __future__ import annotations
import argparse, importlib.util, json, sys
from pathlib import Path
import numpy as np, pandas as pd

MODELS = {"A_full28_noObfNew": "A", "B_no_interval27": "B"}
TARGETS = (0.01, 0.03, 0.05)
KS = range(0, 26)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser()
    for x in ("ws", "run", "rules", "out"): ap.add_argument(f"--{x}", type=Path, required=True)
    a = ap.parse_args(); out = a.out; out.mkdir(parents=True, exist_ok=False)
    E = load(a.ws / "full_compare/eval_compare.py", "eval_compare"); GEN = E.GENERIC
    sc = pd.read_csv(a.run / "scores_dev.csv", float_precision="round_trip"); sc = sc[sc.stage.isin(["calibration", "validation"])]
    assert "test" not in set(pd.read_csv(a.run / "scores_dev.csv", usecols=["stage"]).stage)
    dev = pd.read_csv(a.run / "dev_rows.csv", keep_default_na=False)
    T = pd.DataFrame(json.loads((a.rules / "thresholds_rules.json").read_text()))
    MS = pd.read_csv(a.rules / "metrics_by_seed.csv", float_precision="round_trip")
    V = sc[sc.stage == "validation"].merge(dev[["row_id", "class", "splitGroup", "P"]], on="row_id")
    G = {}
    # 1. per-campaign detection by rule
    camp_rows, chk = [], []
    for (sd, m), g in V.groupby(["cal_seed", "model"]):
        for t in TARGETS:
            for rule in ("R0", "R1", "R2"):
                th = T[(T.rule == rule) & (T.cal_seed == sd) & (T.model == m) & (T.target_fpr == t)].set_index("fold").threshold
                d = g.score.to_numpy() - g.fold.map(th).to_numpy()
                mm, camp = E.metrics(g, d, 0.0)
                ref = MS[(MS.rule == rule) & (MS.model == MODELS[m]) & (MS.cal_seed == sd) & (MS.target_fpr == t)].iloc[0]
                chk.append(mm["TP"] == ref.TP and mm["FP"] == ref.FP and abs(mm["macro_campaign_recall"] - ref.macro_campaign_recall) < 1e-12)
                for c in camp:
                    camp_rows.append({"model": MODELS[m], "rule": rule, "target_fpr": t, "cal_seed": int(sd), **{k: c[k] for k in ("splitGroup", "n", "detected", "recall")},
                                      "in_macro": c["splitGroup"] != GEN, "fpr_all_normal": mm["fpr_all_normal"], "macro": mm["macro_campaign_recall"]})
    G["reproduces_metrics_by_seed"] = bool(all(chk)); assert G["reproduces_metrics_by_seed"]
    C = pd.DataFrame(camp_rows); C.to_csv(out / "campaign_by_seed.csv", index=False, lineterminator="\n", float_format="%.17g")
    fold_of = dev[dev["class"] == "malicious"].groupby("splitGroup").fold.agg(lambda s: ",".join(map(str, sorted(set(s)))))
    S = C.groupby(["model", "target_fpr", "rule", "splitGroup"]).agg(n=("n", "first"), recall_mean=("recall", "mean"), recall_min=("recall", "min"), recall_max=("recall", "max"),
                                                                    seeds_zero=("detected", lambda s: int((s == 0).sum())), seeds_full=("recall", lambda s: int((s == 1).sum()))).reset_index()
    S["folds"] = S.splitGroup.map(fold_of); S["in_macro"] = S.splitGroup != GEN
    S.to_csv(out / "campaign_summary.csv", index=False, lineterminator="\n", float_format="%.17g")
    # 2. macro-drop decomposition vs R0 (seed-mean of per-campaign recall change / K)
    K = int(C[C.in_macro].groupby(["model", "rule", "target_fpr", "cal_seed"]).splitGroup.nunique().iloc[0]); G["K"] = K
    base = C[C.rule == "R0"].set_index(["model", "target_fpr", "cal_seed", "splitGroup"]).recall
    C["delta_vs_R0"] = C.recall - C.set_index(["model", "target_fpr", "cal_seed", "splitGroup"]).index.map(base).to_numpy()
    D = C[C.rule != "R0"].groupby(["model", "target_fpr", "rule", "splitGroup"]).agg(n=("n", "first"), delta_mean=("delta_vs_R0", "mean"), delta_min=("delta_vs_R0", "min"),
                                                                                     seeds_dropped=("delta_vs_R0", lambda s: int((s < 0).sum()))).reset_index()
    D["in_macro"] = D.splitGroup != GEN; D["macro_contribution_pp"] = np.where(D.in_macro, 100 * D.delta_mean / K, np.nan)
    D["share_of_macro_drop"] = D.groupby(["model", "target_fpr", "rule"]).macro_contribution_pp.transform(lambda s: s / s.sum() if s.sum() else np.nan)
    D["pooled_tp_lost_mean"] = -D.delta_mean * D.n
    D.sort_values(["model", "target_fpr", "rule", "macro_contribution_pp"]).to_csv(out / "macro_drop_decomposition.csv", index=False, lineterminator="\n", float_format="%.17g")
    tot = D[D.in_macro].groupby(["model", "target_fpr", "rule"]).macro_contribution_pp.sum()
    ref = MS.groupby(["model", "target_fpr", "rule"]).macro_campaign_recall.mean()
    G["decomposition_sums_to_macro_change"] = bool(all(abs(tot[i] - 100 * (ref[i] - ref[(i[0], i[1], "R0")])) < 1e-9 for i in tot.index)); assert G["decomposition_sums_to_macro_change"]
    # 3. lost campaigns: detected in R0 (>=1 pair) but 0 under the rule, per seed
    L = C.merge(C[C.rule == "R0"][["model", "target_fpr", "cal_seed", "splitGroup", "detected"]].rename(columns={"detected": "det_R0"}), on=["model", "target_fpr", "cal_seed", "splitGroup"])
    L = L[(L.rule != "R0") & (L.det_R0 > 0) & (L.detected == 0)]
    L.groupby(["model", "target_fpr", "rule", "splitGroup"]).agg(n=("n", "first"), seeds_lost=("cal_seed", "size")).reset_index().to_csv(out / "lost_campaigns.csv", index=False, lineterminator="\n")
    # 4. position of malicious scores between R2 and R0 thresholds (3%), per campaign
    pos = []
    Vm = V[V["class"] == "malicious"]
    for (sd, m), g in Vm.groupby(["cal_seed", "model"]):
        tt = {r: T[(T.rule == r) & (T.cal_seed == sd) & (T.model == m) & (T.target_fpr == 0.03)].set_index("fold").threshold for r in ("R0", "R2")}
        t0, t2 = g.fold.map(tt["R0"]).to_numpy(), g.fold.map(tt["R2"]).to_numpy()
        z = g.assign(between=(g.score >= t0) & (g.score < t2), above_R2=g.score >= t2, below_R0=g.score < t0, log10_ratio_R2_R0=np.log10(t2 / t0))
        pos.append(z.groupby("splitGroup").agg(n=("row_id", "size"), above_R2=("above_R2", "sum"), between=("between", "sum"), below_R0=("below_R0", "sum"),
                                               log10_thr_ratio=("log10_ratio_R2_R0", "mean")).reset_index().assign(model=MODELS[m], cal_seed=int(sd)))
    P = pd.concat(pos); P.to_csv(out / "score_position_3pct.csv", index=False, lineterminator="\n", float_format="%.17g")
    P.groupby(["model", "splitGroup"]).agg(n=("n", "first"), above_R2_mean=("above_R2", "mean"), between_mean=("between", "mean"), below_R0_mean=("below_R0", "mean"),
                                           log10_thr_ratio_mean=("log10_thr_ratio", "mean")).reset_index().to_csv(out / "score_position_3pct_summary.csv", index=False, lineterminator="\n", float_format="%.17g")
    # 5. descriptive k-sweep (same construction as the rules); matched realised FPR comparison
    cal = sc[sc.stage == "calibration"]; thr = {}
    for (sd, f, m), g in cal.groupby(["cal_seed", "fold", "model"]):
        s = np.sort(g.score.to_numpy())[::-1]; thr.update({(sd, f, m, k): float(np.nextafter(s[k], np.inf)) for k in KS})
    sw = []
    for (sd, m), g in V.groupby(["cal_seed", "model"]):
        for k in KS:
            th = g.fold.map({f: thr[(sd, f, m, k)] for f in range(5)}).to_numpy()
            mm, _ = E.metrics(g, g.score.to_numpy() - th, 0.0)
            sw.append({"model": MODELS[m], "k": k, "cal_seed": int(sd), **{x: mm[x] for x in ("recall", "fpr_all_normal", "fpr_benign", "fpr_hard_benign", "macro_campaign_recall", "FP", "TP")}})
    W = pd.DataFrame(sw); W.to_csv(out / "k_sweep_by_seed.csv", index=False, lineterminator="\n", float_format="%.17g")
    # guard: sweep at the rule k reproduces rule metrics
    kk = T.groupby(["rule", "model", "target_fpr"]).k.agg(["min", "max"]); assert (kk["min"] == kk["max"]).all()
    ok = []
    for (rule, m, t), r in kk.iterrows():
        w = W[(W.model == MODELS[m]) & (W.k == r["min"])].set_index("cal_seed"); ms = MS[(MS.rule == rule) & (MS.model == MODELS[m]) & (MS.target_fpr == t)].set_index("cal_seed")
        ok.append(np.allclose(w.loc[ms.index, "recall"], ms.recall, atol=0, rtol=0) and np.array_equal(w.loc[ms.index, "FP"], ms.FP))
    G["sweep_reproduces_rule_metrics"] = bool(all(ok)); assert G["sweep_reproduces_rule_metrics"]
    WS = W.groupby(["model", "k"]).agg(fpr_mean=("fpr_all_normal", "mean"), fpr_min=("fpr_all_normal", "min"), fpr_max=("fpr_all_normal", "max"), hb_fpr_mean=("fpr_hard_benign", "mean"),
                                       recall_mean=("recall", "mean"), recall_min=("recall", "min"), macro_mean=("macro_campaign_recall", "mean"), macro_min=("macro_campaign_recall", "min"),
                                       macro_max=("macro_campaign_recall", "max")).reset_index()
    WS.to_csv(out / "k_sweep_summary.csv", index=False, lineterminator="\n", float_format="%.17g")
    # matched pairs: for each A k, B k with closest mean FPR
    mt = []
    for _, ra in WS[WS.model == "A"].iterrows():
        b = WS[WS.model == "B"]; rb = b.iloc[(b.fpr_mean - ra.fpr_mean).abs().argmin()]
        mt.append({"A_k": int(ra.k), "B_k": int(rb.k), "A_fpr": ra.fpr_mean, "B_fpr": rb.fpr_mean, "A_recall": ra.recall_mean, "B_recall": rb.recall_mean,
                   "A_macro": ra.macro_mean, "B_macro": rb.macro_mean, "A_hb_fpr": ra.hb_fpr_mean, "B_hb_fpr": rb.hb_fpr_mean})
    pd.DataFrame(mt).to_csv(out / "matched_fpr_A_vs_B.csv", index=False, lineterminator="\n", float_format="%.17g")
    # per-campaign at matched points of interest
    Wc = []
    for (sd, m), g in V.groupby(["cal_seed", "model"]):
        for k in KS:
            th = g.fold.map({f: thr[(sd, f, m, k)] for f in range(5)}).to_numpy(); _, camp = E.metrics(g, g.score.to_numpy() - th, 0.0)
            Wc += [{"model": MODELS[m], "k": k, "cal_seed": int(sd), "splitGroup": c["splitGroup"], "n": c["n"], "detected": c["detected"], "recall": c["recall"]} for c in camp]
    pd.DataFrame(Wc).groupby(["model", "k", "splitGroup"]).agg(n=("n", "first"), recall_mean=("recall", "mean"), seeds_zero=("detected", lambda s: int((s == 0).sum()))).reset_index() \
        .to_csv(out / "k_sweep_campaign_summary.csv", index=False, lineterminator="\n", float_format="%.17g")
    (out / "guards.json").write_text(json.dumps(G, indent=1) + "\n"); print(json.dumps(G))


if __name__ == "__main__":
    main()
