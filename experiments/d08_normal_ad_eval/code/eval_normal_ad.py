"""Evaluate the 12 operating points on the frozen normal A-D pairs (SELECTION_CRITERIA.md section 6). No training.

Models: the stored final models of experiments/d08_seed10_stability/stageA/models (A and B, 10 calibration seeds each).
Thresholds: per (model, seed), the stored final-calibration normal scores (460 pairs, stage final_calibration in scores_dev.csv),
rule R0/R1/R2 (d08_calibration_rules/code/compare_rules.k_rule, threshold = nextafter(s_(k+1), +inf)), target 3% / 5%;
decision score >= threshold. Test is not read.
Guards (all must hold before any A-D pair is scored):
  G1 the encoding used here (feature_matrix of the PR #13 snapshot on train.csv + X1 columns) re-scores the stored final-calibration
     rows of every model bit-for-bit (scores_dev.csv, round_trip)
  G2 R0 thresholds == stored final thresholds in thresholds.json (bitwise) for 3% and 5%
  G3 the frozen pair file matches the sha256 recorded at freeze; package.json 7 + obfChangedFileCount present for every pair (obf ratios and X1 may be empty)
Uncertainty: two separate things are reported. (1) per seed: Wilson 95% interval of that seed's FP / n (fp_by_group_seed.csv; the
  summary gives the range of the 10 seed intervals' bounds); (2) seed-to-seed variation of FPR (mean, sd, min, max). No interval is computed for
  the 10-seed mean FPR (seeds share the same pairs, so a Wilson interval at the mean FP count is not a valid 95% CI for it).
Outputs: scores_ad.csv (pair x model x seed), thresholds_final_rules.json, fp_by_group_seed.csv, group_summary.csv, fp_pairs.csv, guards.json
Usage: python -I -B eval_normal_ad.py --ws <d08_recovery> --exp <model-training/experiments> --pairs <frozen pairs.csv> --pairs-sha256 <hex> --out <dir>
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, math, sys
from pathlib import Path
import numpy as np, pandas as pd, lightgbm as lgb

KEY = ["package", "old_version", "new_version"]
MODELS = {"A": "A_full28_noObfNew", "B": "B_no_interval27"}
RULES, TARGETS = ("R0", "R1", "R2"), (0.03, 0.05)
X1_BOOL = {"installHookArgsChanged", "installHookRefFileChanged"}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def wilson(k, n, z=1.959963984540054):
    if n == 0: return (math.nan, math.nan)
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def encode(frame, cols):
    """string table -> numeric frame as run_f28_f27.prepare/add_features: True/False -> 1/0, '' -> NaN, updateType kept as string."""
    x = frame.copy()
    for c in cols:
        if c == "updateType": continue
        x[c] = pd.to_numeric(x[c].astype(str).replace({"True": "1", "False": "0", "": np.nan, "None": np.nan, "nan": np.nan}), errors="raise")
    return x


def main():
    ap = argparse.ArgumentParser()
    for k in ("ws", "exp", "pairs", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    ap.add_argument("--pairs-sha256", required=True); a = ap.parse_args(); out = a.out; out.mkdir(parents=True, exist_ok=False)
    snap = load(a.ws / "pr13_snapshot.py", "pr13_snapshot"); CR = load(a.exp / "d08_calibration_rules/code/compare_rules.py", "compare_rules")
    st = a.exp / "d08_seed10_stability/stageA"; G = {}
    sc = pd.read_csv(st / "scores_dev.csv", float_precision="round_trip"); fc = sc[sc.stage == "final_calibration"]
    dev = pd.read_csv(st / "dev_rows.csv", keep_default_na=False)
    TH = pd.DataFrame(json.loads((st / "thresholds.json").read_text())); TH = TH[TH.stage == "final"]
    tr = pd.read_csv(a.ws / "inputs/train.csv", dtype=str, keep_default_na=False)
    x1 = pd.read_csv(a.ws / "full_compare/extraction/results/features_x1x3d_d08.csv", dtype=str, keep_default_na=False)
    x1 = x1[x1.split == "train"]
    boosters, cols = {}, {}
    for m, name in MODELS.items():
        for p in sorted((st / "models").glob(f"{name}__seed*.txt")):
            s = int(p.stem.split("seed")[1]); b = lgb.Booster(model_file=str(p)); boosters[(m, s)] = b; cols[m] = b.feature_name()
    assert len(boosters) == 20 and len(cols["A"]) == 28 and len(cols["B"]) == 27
    X1c = [c for c in cols["A"] if c in set(x1.columns) - set(KEY)]
    # G1
    ref = dev.merge(tr, on=KEY, how="left").merge(x1[KEY + X1c], on=KEY, how="left")
    bad = 0
    for (m, s), b in boosters.items():
        g = fc[(fc.model == MODELS[m]) & (fc.cal_seed == s)]; rows = ref.set_index("row_id").loc[g.row_id]
        pred = b.predict(snap.feature_matrix(encode(rows, cols[m]), cols[m], "M_full"), num_threads=2)
        bad += int(not np.array_equal(pred, g.score.to_numpy()))
    G["G1_encoding_rescores_final_calibration_bitwise"] = bad == 0
    # thresholds + G2
    lab = dev.set_index("row_id")["class"]; T = []
    for (m, s), b in boosters.items():
        cal = fc[(fc.model == MODELS[m]) & (fc.cal_seed == s)]; assert (cal.row_id.map(lab) != "malicious").all(); v = cal.score.to_numpy(); n = len(v)
        for t in TARGETS:
            for r in RULES:
                k = CR.k_rule(r, n, t); thr = CR.threshold_for(v, k)
                T.append({"model": m, "cal_seed": s, "target_fpr": t, "rule": r, "n_cal": n, "k": k, "threshold": thr, "cal_fp": int((v >= thr).sum())})
    T = pd.DataFrame(T); (out / "thresholds_final_rules.json").write_text(json.dumps(T.to_dict("records"), indent=0) + "\n")
    r0 = T[T.rule == "R0"].merge(TH.assign(model=TH.model.map({v: k for k, v in MODELS.items()}))[["model", "cal_seed", "target_fpr", "threshold"]],
                                 on=["model", "cal_seed", "target_fpr"], suffixes=("", "_stored"))
    G["G2_R0_equals_stored_final_thresholds_bitwise"] = bool(len(r0) == 40 and np.array_equal(r0.threshold.to_numpy(), r0.threshold_stored.to_numpy()))
    # G3
    G["G3_pairs_sha256"] = sha(a.pairs) == a.pairs_sha256
    P = pd.read_csv(a.pairs, dtype=str, keep_default_na=False); need = [c for c in cols["A"] if c not in X1c and not c.startswith("obf") or c == "obfChangedFileCount"]   # obf ratios are structurally empty without changed JS
    G["G3_model_columns_present"] = bool(set(cols["A"]) <= set(P.columns) and (P[need] != "").all().all())
    (out / "guards.json").write_text(json.dumps(G, indent=1) + "\n"); assert all(G.values()), G
    # score A-D
    PX = encode(P, cols["A"]); S = []
    for (m, s), b in boosters.items():
        S.append(pd.DataFrame({**{k: P[k] for k in KEY}, "group": P.group, "model": m, "cal_seed": s,
                               "score": b.predict(snap.feature_matrix(PX, cols[m], "M_full"), num_threads=2)}))
    S = pd.concat(S, ignore_index=True); S.to_csv(out / "scores_ad.csv", index=False, lineterminator="\n", float_format="%.17g")
    rows, fps = [], []
    groups = {"A": ["A"], "B": ["B"], "C": ["C"], "D": ["D"], "B+C (C1)": ["B", "C"], "all A-D": ["A", "B", "C", "D"]}
    for _, t in T.iterrows():
        g = S[(S.model == t.model) & (S.cal_seed == t.cal_seed)]; flag = g.score.to_numpy() >= t.threshold
        fps.append(g[flag].assign(rule=t.rule, target_fpr=t.target_fpr))
        for gname, members in groups.items():
            msk = g.group.isin(members).to_numpy(); n = int(msk.sum()); k = int((flag & msk).sum()); lo, hi = wilson(k, n)
            rows.append({"operating_point": f"{t.model}-{t.rule}@{round(t.target_fpr * 100)}%", "model": t.model, "rule": t.rule, "target_fpr": t.target_fpr,
                         "cal_seed": int(t.cal_seed), "group": gname, "n": n, "fp": k, "fpr": k / n if n else math.nan, "wilson_lo": lo, "wilson_hi": hi})
    R = pd.DataFrame(rows); R.to_csv(out / "fp_by_group_seed.csv", index=False, lineterminator="\n", float_format="%.17g")
    F = pd.concat(fps); F.groupby(KEY + ["group", "model", "rule", "target_fpr"]).cal_seed.size().rename("seeds_flagged").reset_index() \
        .to_csv(out / "fp_pairs.csv", index=False, lineterminator="\n", float_format="%.17g")
    V = pd.read_csv(a.exp / "d08_final_selection/results/candidates.csv", float_precision="round_trip").set_index("candidate")
    Su = R.groupby(["operating_point", "group"]).agg(n=("n", "first"), fp_mean=("fp", "mean"), fp_min=("fp", "min"), fp_max=("fp", "max"), fpr_mean=("fpr", "mean"),
                                                    fpr_min=("fpr", "min"), fpr_max=("fpr", "max"), fpr_sd=("fpr", "std"), seed_wilson_lo_min=("wilson_lo", "min"), seed_wilson_lo_max=("wilson_lo", "max"),
                                                    seed_wilson_hi_min=("wilson_hi", "min"), seed_wilson_hi_max=("wilson_hi", "max")).reset_index()
    Su["validation_fpr_mean"] = Su.operating_point.map(V.fpr_mean); Su["ratio_to_validation_fpr"] = Su.fpr_mean / Su.validation_fpr_mean
    Su.to_csv(out / "group_summary.csv", index=False, lineterminator="\n", float_format="%.17g")
    print(json.dumps(G)); print(Su[Su.group.isin(["A", "B", "C", "D", "all A-D"])].pivot(index="operating_point", columns="group", values="fpr_mean").round(4).to_string())


if __name__ == "__main__":
    main()
