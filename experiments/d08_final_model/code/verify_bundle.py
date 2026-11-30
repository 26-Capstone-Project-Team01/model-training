"""Verify the final model bundle against the DepBee service's own predictor (read-only import, no service code changed).

Loads bundle/manifest.json + model.txt with depbee.inference.lightgbm.LightGBMPredictor (DepBee checkout given by --depbee), builds
analyzer-style feature dicts (bool -> Python bool, missing -> None, updateType -> str) for the D08 Test-684 rows and the frozen
normal A-D pairs, and checks that service-path scores and decisions equal the evaluation scores bit for bit:
  Test: d08_final_model/test/test_scores.csv ; A-D: d08_normal_ad_eval/results/scores_ad.csv (model B, seed 20261109).
Usage: python -I -B verify_bundle.py --ws <d08_recovery> --exp <experiments> --depbee <depbee checkout> --out <file.json>
"""
from __future__ import annotations
import argparse, json, math, sys
from pathlib import Path
import pandas as pd

KEY = ["package", "old_version", "new_version"]
X1 = ["installHookNewProgramCount", "installHookArgsChanged", "installHookRefFileChanged", "installHookNewExternalExecCount", "addedProcExecCallCount", "addedNetworkCallCount"]


def value(name, raw, P):
    if raw in ("", "nan", "None"): return None
    if name in P.categories: return raw
    if name in P.boolean_features: return {"True": True, "False": False, "1.0": True, "0.0": False, "1": True, "0": False}[raw]
    v = float(raw); return int(v) if v.is_integer() and name in ("newDependencyCount", "obfChangedFileCount") or name in X1 and name not in P.boolean_features else v


def main():
    ap = argparse.ArgumentParser()
    for k in ("ws", "exp", "depbee", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    a = ap.parse_args(); sys.path.insert(0, str(a.depbee / "src"))
    from depbee.inference.lightgbm import LightGBMPredictor
    b = a.exp / "d08_final_model/bundle"; P = LightGBMPredictor(b); man = json.loads((b / "manifest.json").read_text())
    G = {"predictor_loaded_with_manifest_guards": True, "threshold_equals_manifest": P.threshold == man["threshold"], "feature_names_equal": P.feature_names == man["feature_names"]}
    # Test rows
    te = pd.read_csv(a.ws / "test_input/test.csv", dtype=str, keep_default_na=False)
    x1 = pd.read_csv(a.ws / "full_compare/extraction/results/features_x1x3d_d08.csv", dtype=str, keep_default_na=False); x1 = x1[x1.split == "test"]
    te = te.merge(x1[KEY + X1], on=KEY, how="left", validate="one_to_one").fillna("")
    ts = pd.read_csv(a.exp / "d08_final_model/test/test_scores.csv", float_precision="round_trip")
    te = te.merge(ts[KEY + ["score", "detected"]], on=KEY, validate="one_to_one")
    s = [P.predict({n: value(n, r[n], P) for n in P.feature_names}) for _, r in te.iterrows()]
    G["test_scores_equal_bitwise"] = bool((pd.Series(s).to_numpy() == te.score.to_numpy()).all())
    G["test_decisions_equal"] = bool(((pd.Series(s) >= P.threshold).astype(int).to_numpy() == te.detected.to_numpy()).all())
    # A-D pairs
    ad = pd.read_csv(a.exp / "d08_normal_collection_main/results/pairs.csv", dtype=str, keep_default_na=False)
    sa = pd.read_csv(a.exp / "d08_normal_ad_eval/results/scores_ad.csv", float_precision="round_trip", dtype={"old_version": str, "new_version": str})
    sa = sa[(sa.model == "B") & (sa.cal_seed == 20261109)]; ad = ad.merge(sa[KEY + ["score"]], on=KEY, validate="one_to_one")
    s2 = [P.predict({n: value(n, r[n], P) for n in P.feature_names}) for _, r in ad.iterrows()]
    G["ad_scores_equal_bitwise"] = bool((pd.Series(s2).to_numpy() == ad.score.to_numpy()).all())
    G["n_test"], G["n_ad"] = len(te), len(ad)
    a.out.write_text(json.dumps(G, indent=1) + "\n"); print(json.dumps(G)); assert all(v for v in G.values() if isinstance(v, bool)), G


if __name__ == "__main__":
    main()
