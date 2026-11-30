"""Final single model on the existing D08 Test-684 (development evaluation: this Test set was used repeatedly in earlier D08 runs).

Model: experiments/d08_seed10_stability/stageA/models/B_no_interval27__seed20261109.txt (stored, no training).
Threshold: the stored exact final threshold for (B_no_interval27, cal_seed 20261109, target 0.05) from thresholds.json (rule R0,
final calibration 460 normals); decision score >= threshold. Nothing is re-estimated on Test.
Test preparation is the same as d08_g2g_f28_f27/code/eval_f28_f27.py (same files, hashes, merges, encoding, disjointness check).
Cross-check: scores and metrics must equal the stored seed10 stage B results for this model/seed/target exactly.
Usage: python -I -B eval_test_final.py --ws <d08_recovery> --exp <experiments> --bundle <bundle dir> --out <dir>
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, sys
from pathlib import Path
import numpy as np, pandas as pd, lightgbm as lgb

TEST_SHA256 = "21a7c19ea5b5128f69ee4d253db138726bac3c74eeb92d52f87dde94219e45ea"
MODEL, SEED, TARGET = "B_no_interval27", 20261109, 0.05


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser()
    for k in ("ws", "exp", "bundle", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    a = ap.parse_args(); ws = a.ws; out = a.out; out.mkdir(parents=True, exist_ok=False); st = a.exp / "d08_seed10_stability/stageA"
    R = load(ws / "run_m1m4.py", "run_m1m4"); snap = load(ws / "pr13_snapshot.py", "snap"); FT = load(ws / "final_g2f/final_train.py", "final_train")
    E = load(ws / "full_compare/eval_compare.py", "eval_compare")
    lock = json.loads((st / "lock.json").read_text()); assert sha(st / "lock.json") == (st / "lock.sha256").read_text().split()[0]
    man = json.loads((a.bundle / "manifest.json").read_text()); G = {}
    G["bundle_model_sha256_equals_lock"] = sha(a.bundle / "model.txt") == man["model_sha256"] == lock["model_sha256"][f"{MODEL}__seed{SEED}.txt"]
    TH = pd.DataFrame(json.loads((st / "thresholds.json").read_text()))
    thr = TH[(TH.stage == "final") & (TH.model == MODEL) & (TH.cal_seed == SEED) & (TH.target_fpr == TARGET)].threshold
    assert len(thr) == 1; thr = float(thr.iloc[0]); G["bundle_threshold_equals_stored_bitwise"] = man["threshold"] == thr
    # ---- Test preparation (as eval_f28_f27.py)
    test_csv = ws / "test_input/test.csv"; assert sha(test_csv) == TEST_SHA256
    te = pd.read_csv(test_csv, dtype=str, keep_default_na=False); assert len(te) == 684
    sa = pd.read_csv(R.INP / "split_assignment.csv", dtype=str, keep_default_na=False); gr = pd.read_csv(R.INP / "malicious_pair_groups.csv", dtype=str, keep_default_na=False)
    te = te.merge(sa[R.KEY + ["class", "splitGroup", "split"]], on=R.KEY, how="left", validate="one_to_one"); assert (te.split == "test").all()
    te = te.merge(gr[R.KEY + ["largestChangedJsSha1", "changedJsSetSha1", "addedDependencies", "addedInstallHooks"]], on=R.KEY, how="left").fillna("")
    te["label"] = te.label.astype(int); te["P"] = te.apply(R.payload_key, axis=1)
    fpath = ws / "full_compare/extraction/results/features_x1x3d_d08.csv"; assert sha(fpath) == lock["inputs_sha256"]["features"]
    feat = pd.read_csv(fpath, dtype={"old_version": str, "new_version": str}); feat = feat[feat.split == "test"].drop(columns="split")
    cols_all = sorted({c for v in lock["feature_sets"].values() for c in v}); Xt = te.copy()
    for c in cols_all:
        if c in Xt.columns and c != "updateType": Xt[c] = pd.to_numeric(Xt[c].replace({"True": "1", "False": "0", "": np.nan}))
    xcols = [c for c in feat.columns if c not in R.KEY + ["source", "extract_status", "error_stage"]]
    Xt = Xt.merge(feat[R.KEY + xcols + ["source", "extract_status"]], on=R.KEY, how="left", validate="one_to_one")
    Xd, _, _ = FT.prepare(snap)
    both = pd.concat([Xd.assign(_side="dev"), Xt.assign(_side="test")], ignore_index=True)
    cf = both[["package", "label", "splitGroup", "largestChangedJsSha1", "changedJsSetSha1", "class"]].copy()
    cf.loc[cf.label == 0, ["splitGroup", "largestChangedJsSha1", "changedJsSetSha1"]] = ""
    both["component"] = snap.components(cf)
    chk = lambda d: d.assign(splitGroup=d.splitGroup.where(d.label == 1, ""), largestChangedJsSha1=d.largestChangedJsSha1.where(d.label == 1, ""),
                             changedJsSetSha1=d.changedJsSetSha1.where(d.label == 1, ""))
    snap.check_disjoint(chk(both[both._side == "dev"]), chk(both[both._side == "test"])); G["train_test_disjoint"] = True
    # ---- score with the bundle model
    b = lgb.Booster(model_file=str(a.bundle / "model.txt")); cols = man["feature_names"]; assert b.feature_name() == cols
    s = b.predict(snap.feature_matrix(Xt, cols, "M_full"), num_threads=2)
    ref = pd.read_csv(a.exp / "d08_seed10_stability/stageB/test_scores.csv", float_precision="round_trip")
    ref = ref[(ref.model == MODEL) & (ref.cal_seed == SEED)]
    mm = Xt[R.KEY].merge(ref[R.KEY + ["score"]], on=R.KEY, how="left", validate="one_to_one")
    G["scores_equal_stored_stageB_bitwise"] = bool(np.array_equal(mm.score.to_numpy(), s))
    m, camp = E.metrics(Xt, s, thr)
    m["PR_AUC"] = float(E.average_precision_score(Xt["class"] == "malicious", s)); m["ROC_AUC"] = float(E.roc_auc_score(Xt["class"] == "malicious", s))
    sb = pd.read_csv(a.exp / "d08_seed10_stability/stageB/metrics_by_seed.csv", float_precision="round_trip")
    sb = sb[(sb.set == "test684") & (sb.model == MODEL) & (sb.cal_seed == SEED) & (sb.target_fpr == TARGET)].iloc[0]
    G["metrics_equal_stored_stageB"] = all(m[k] == sb[k] for k in ("TP", "FP", "FN", "TN")) and abs(m["macro_campaign_recall"] - sb.macro_campaign_recall) < 1e-12
    js = (Xt.largestChangedJsSha1 != "").to_numpy(); mal = (Xt["class"] == "malicious").to_numpy(); sel = s >= thr
    m.update({"threshold": thr, "recall_js_changed": float(sel[mal & js].mean()), "n_js_changed": int((mal & js).sum()),
              "recall_no_js_change": float(sel[mal & ~js].mean()), "n_no_js_change": int((mal & ~js).sum()),
              "n_benign": int((Xt["class"] == "benign").sum()), "n_hard_benign": int((Xt["class"] == "hard_benign").sum()), "n_malicious": int(mal.sum())})
    G = {k: bool(v) for k, v in G.items()}; (out / "guards.json").write_text(json.dumps(G, indent=1) + "\n"); assert all(G.values()), G
    (out / "test_metrics.json").write_text(json.dumps({"model": f"{MODEL}__seed{SEED}", "target_fpr": TARGET, "rule": "R0", "test": "D08 Test-684 (development evaluation, used repeatedly)",
                                                         **{k: (float(v) if isinstance(v, (np.floating, float)) else int(v) if isinstance(v, (np.integer, int)) else v) for k, v in m.items()}}, indent=1) + "\n")
    pd.DataFrame(camp).to_csv(out / "test_campaign_recall.csv", index=False, lineterminator="\n", float_format="%.17g")
    pd.DataFrame({**{k: Xt[k] for k in R.KEY}, "class": Xt["class"], "splitGroup": Xt.splitGroup, "js_changed": js.astype(int), "score": s, "detected": sel.astype(int)}) \
        .to_csv(out / "test_scores.csv", index=False, lineterminator="\n", float_format="%.17g")
    print(json.dumps(G)); print(json.dumps({k: m[k] for k in ("TP", "FP", "FN", "TN", "recall", "fpr_all_normal", "fpr_benign", "fpr_hard_benign", "macro_campaign_recall", "K", "PR_AUC")}, indent=1))


if __name__ == "__main__":
    main()
