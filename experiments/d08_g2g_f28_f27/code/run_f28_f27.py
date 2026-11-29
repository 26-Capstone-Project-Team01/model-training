"""D08 G2g: full28_noObfNew (28 features) vs no_interval27 (27 = full28_noObfNew - updateInterval), D06 training condition.

STAGE A only (Test is never read here): G2g 5-fold CV + final training + threshold lock.
Identical to exp/d08-full-model-compare run_compare.py for these two models except the group mapping (merge_G2g.json):
  D08 Train minus clipper 6, PR #13 components() / run_m1m4.greedy_folds(), normal-only calibration
  (CV: rng seed = cal_seed + fold, 25% of the 4 other folds' normals; final: rng seed = cal_seed, 25% of Train normals),
  D06 condition = fit rows of D06 era, PR #13 LightGBM params, 200 rounds, PR #13 calibrate "ML" at FPR 1 / 3 / 5 %.
  Both models use exactly the same fit / calibration / validation rows in every (seed, fold) cell.
Guards (all must pass before anything is locked):
  G1 prepare() with merge_G2f.json == final_train.prepare() (the code path of every earlier D08 run)
  G2 G2g folds == g2g recovery folds/fold_assignment.csv
  G3 full28_noObfNew|D06 CV scores under G2f folds == stored stage A scores_dev (bitwise, after the same CSV round trip)
  G4 full28_noObfNew|D06 final models == stored stage A model files (bytes) and final thresholds == stage A lock
  G5 every stored threshold, read back from thresholds.json, reproduces the calibration FP count of its cell on the stored calibration scores
Precision: PR #13 calibrate() returns threshold = nextafter(boundary, +inf), one ulp above a calibration normal score; pandas'
  default CSV float format (16 significant digits) can drop that ulp and turn boundary ties into positives. Scores and thresholds
  are therefore written with %.17g (exact round trip) and read back with float_precision="round_trip"; thresholds.json holds the exact values.
Usage: python -I -B run_f28_f27.py --ws <d08_recovery> --g2g <experiments/d08_g2g_recovery> --out <new dir>
"""
from __future__ import annotations
import argparse, gzip, hashlib, importlib.util, json, platform, sys, time
from pathlib import Path
import numpy as np, pandas as pd, lightgbm as lgb, sklearn

TARGETS = [0.01, 0.03, 0.05]
MODELS = {"A_full28_noObfNew": None, "B_no_interval27": "updateInterval"}   # name -> feature removed from full28_noObfNew


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def prepare(R, snap, ws, cfg_path):
    """final_train.prepare() with the group-mapping file as a parameter (body unchanged otherwise)."""
    T, F29 = R.load_inputs()
    F28 = [f for f in F29 if f != "updateInterval"]
    ex = pd.read_csv(ws / "g2f/config/dev_exclusion_clipper6.csv", dtype=str, keep_default_na=False)
    exk = set(map(tuple, ex[R.KEY].values)); assert len(exk) == 6
    is_ex = T[R.KEY].apply(tuple, axis=1).isin(exk); assert is_ex.sum() == 6 and (T[is_ex].label == 1).all()
    T = T[~is_ex].copy()
    cfg = json.load(open(cfg_path))
    T["splitGroup_orig"] = T.splitGroup; T["splitGroup"] = T.splitGroup.replace(cfg["group_merge"])
    for o in cfg["row_override"]:
        if (o["package"], o["old_version"], o["new_version"]) in exk: continue
        m = (T.package == o["package"]) & (T.old_version == o["old_version"]) & (T.new_version == o["new_version"])
        assert m.sum() == 1; T.loc[m, "splitGroup"] = o["splitGroup"]
    T["v28"] = T[F28].agg("|".join, axis=1); T["P"] = T.apply(R.payload_key, axis=1); T["_v"] = T.new_version.map(R.vkey)
    X = T.copy()
    for c in F28:
        if c != "updateType": X[c] = pd.to_numeric(X[c].replace({"True": "1", "False": "0", "": np.nan}))
    cf = T[["package", "label", "splitGroup", "largestChangedJsSha1", "changedJsSetSha1", "class"]].copy()
    cf.loc[cf.label == 0, ["splitGroup", "largestChangedJsSha1", "changedJsSetSha1"]] = ""
    X["component"] = snap.components(cf)
    return X, F29


def add_features(X, R, snap, features_csv, X1):
    X = X.copy()
    X["updateInterval"] = pd.to_numeric(X.updateInterval.replace("", np.nan))
    feat = pd.read_csv(features_csv, dtype={"old_version": str, "new_version": str}, keep_default_na=True)
    feat = feat[feat.split == "train"]
    X = X.merge(feat[R.KEY + X1 + ["extract_status"]], on=R.KEY, how="left", validate="one_to_one")
    assert X.extract_status.notna().all() and len(X) == 5338
    cf = X[["package", "label", "splitGroup", "largestChangedJsSha1", "changedJsSetSha1", "class"]].copy()
    cf.loc[cf.label == 0, ["splitGroup", "largestChangedJsSha1", "changedJsSetSha1"]] = ""
    X["fold"] = R.greedy_folds(X.assign(splitGroup=cf.splitGroup), snap)
    return X


def train_score(R, snap, d, cols, parts, save=None):
    bst = lgb.train(R.LGB_PARAMS, lgb.Dataset(snap.feature_matrix(d, cols, "M_full"), label=d.label.to_numpy(), categorical_feature=["updateType"],
                                              feature_name=cols), num_boost_round=R.ROUNDS)
    if save: bst.save_model(str(save))
    return bst, [bst.predict(snap.feature_matrix(p, cols, "M_full"), num_threads=2) if len(p) else np.array([]) for p in parts]


def run_cv(R, snap, X, sets, seeds, tag):
    scores, thr, log, assign = [], [], [], []
    for seed in seeds:
        for f in range(5):
            val, rest = X[X.fold == f], X[X.fold != f]
            is_cal = R.normal_only_calibration(rest, seed + f); cal, fit = rest[is_cal], rest[~is_cal]
            d = fit[fit.era == "D06"]
            assign.append(pd.DataFrame({"cal_seed": seed, "fold": f, "row_id": X.row_id.to_numpy(),
                                        "stage": np.select([X.fold == f, X.row_id.isin(cal.row_id), X.row_id.isin(d.row_id)], ["validation", "calibration", "fit"], "unused_fit_non_D06")}))
            for name, cols in sets.items():
                bst, (sc, sv) = train_score(R, snap, d, cols, (cal, val))
                log.append({"grouping": tag, "stage": "cv", "cal_seed": seed, "fold": f, "model": name, "n_features": len(cols), "fit_rows": len(d),
                            "fit_malicious": int(d.label.sum()), "fit_normal": int((d.label == 0).sum()), "cal_rows": len(cal), "val_rows": len(val), "trees": bst.num_trees()})
                scores.append(pd.DataFrame({"stage": "calibration", "cal_seed": seed, "fold": f, "model": name, "row_id": cal.row_id.to_numpy(), "score": sc}))
                scores.append(pd.DataFrame({"stage": "validation", "cal_seed": seed, "fold": f, "model": name, "row_id": val.row_id.to_numpy(), "score": sv}))
                for t in TARGETS:
                    c = snap.calibrate(sc, cal.label.to_numpy(), np.zeros(len(cal), bool), "ML", t)
                    thr.append({"stage": "cv", "cal_seed": seed, "fold": f, "model": name, "target_fpr": t, "threshold": float(c["threshold"]),
                                "cal_fp": c["calibration_fp"], "cal_normal": c["calibration_normal"]})
    return pd.concat(scores, ignore_index=True), pd.DataFrame(thr), pd.DataFrame(log), pd.concat(assign, ignore_index=True)


def main():
    ap = argparse.ArgumentParser()
    for k in ("ws", "g2g", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    a = ap.parse_args(); ws = a.ws
    R = load(ws / "run_m1m4.py", "run_m1m4"); assert sha(ws / "pr13_snapshot.py") == R.SNAPSHOT_SHA256
    snap = load(ws / "pr13_snapshot.py", "snap"); FT = load(ws / "final_g2f/final_train.py", "final_train")
    RC = load(ws / "full_compare/run_compare.py", "run_compare")                      # X1 list and feature_sets() only
    stA = ws / "full_compare/stageA"; lock_ref = json.loads((stA / "lock.json").read_text())
    assert sha(stA / "lock.json") == (stA / "lock.sha256").read_text().split()[0]
    features_csv = ws / "full_compare/extraction/results/features_x1x3d_d08.csv"; assert sha(features_csv) == lock_ref["inputs_sha256"]["features"]
    g2g_cfg = a.g2g / "mappings/merge_G2g.json"; g2g_folds = a.g2g / "folds/fold_assignment.csv"
    out = a.out; out.mkdir(parents=True, exist_ok=False); (out / "models").mkdir()
    t0 = time.time(); guards = {}

    # G1: parameterised prepare() reproduces the shared D08 preparation with the G2f mapping
    X_ref, _, _ = FT.prepare(snap)
    X_f, F29 = prepare(R, snap, ws, ws / "g2f/config/merge_G2f.json")
    guards["G1_prepare_G2f_equals_final_train_prepare"] = bool(X_f.equals(X_ref))
    S = RC.feature_sets(F29); A = S["full28_noObfNew"]; assert A == lock_ref["feature_sets"]["full28_noObfNew"] and len(A) == 28
    sets = {"A_full28_noObfNew": A, "B_no_interval27": [c for c in A if c != "updateInterval"]}; assert len(sets["B_no_interval27"]) == 27

    # G3: model A under G2f folds == stored stage A CV scores
    Xf = add_features(X_f, R, snap, features_csv, RC.X1)
    old_fa = pd.read_csv(ws / "g2f/run/fold_assignment.csv")
    assert (Xf.set_index("row_id").fold.loc[old_fa.row_id].to_numpy() == old_fa.fold.to_numpy()).all()
    scG2f, _, _, _ = run_cv(R, snap, Xf, {"A_full28_noObfNew": A}, R.CAL_SEEDS, "G2f")
    tmp = out / "_guard_cv_G2f.csv"; scG2f.to_csv(tmp, index=False, lineterminator="\n"); scG2f = pd.read_csv(tmp); tmp.unlink()
    ref = pd.read_csv(stA / "scores_dev.csv.gz"); ref = ref[ref.stage.isin(["calibration", "validation"]) & (ref.model == "full28_noObfNew|D06")]
    k = ["cal_seed", "fold", "stage", "row_id"]
    n_, r_ = scG2f.sort_values(k), ref.sort_values(k)
    guards["G3_cv_G2f_model_A_equals_stageA"] = bool(len(n_) == len(r_) and np.array_equal(n_[k].to_numpy(), r_[k].to_numpy()) and np.array_equal(n_.score.to_numpy(), r_.score.to_numpy()))

    # G2g data
    X_g, _ = prepare(R, snap, ws, g2g_cfg)
    X = add_features(X_g, R, snap, features_csv, RC.X1)
    fa = pd.read_csv(g2g_folds)
    guards["G2_folds_equal_g2g_recovery"] = bool((X.set_index("row_id").fold.loc[fa.row_id].to_numpy() == fa.fold.to_numpy()).all()
                                                and (X.set_index("row_id").component.loc[fa.row_id].to_numpy() == fa.component.to_numpy()).all())
    # P sanitisation as in the stored G2f/G2g fold files: install-hook payload keys (command strings, possibly IOC) -> sha1[:16] tag (1:1)
    rows_out = X[R.KEY + ["row_id", "class", "era", "splitGroup_orig", "splitGroup", "component", "fold", "P", "largestChangedJsSha1", "extract_status"]].copy()
    rows_out["P"] = rows_out.P.map(lambda p: "nojs:sha1:" + hashlib.sha1(p.encode()).hexdigest()[:16] if p.startswith("nojs:") else p)
    assert rows_out.P.nunique() == X.P.nunique()
    rows_out.to_csv(out / "dev_rows.csv", index=False, lineterminator="\n")
    scores, thr, log, assign = run_cv(R, snap, X, sets, R.CAL_SEEDS, "G2g")
    with open(out / "cell_assignment.csv.gz", "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:   # deterministic bytes
        gz.write(assign.to_csv(index=False, lineterminator="\n").encode())
    print(f"cv done {time.time() - t0:.0f}s", flush=True)

    # final models (Train only, D06 condition)
    fs, ft, fl, fcal = [], [], [], []
    for seed in R.CAL_SEEDS:
        is_cal = R.normal_only_calibration(X, seed); cal, fit = X[is_cal], X[~is_cal]; d = fit[fit.era == "D06"]
        fcal.append(cal[R.KEY + ["row_id", "class"]].assign(cal_seed=seed))
        for name, cols in sets.items():
            path = out / "models" / f"{name}__seed{seed}.txt"
            bst, (sc,) = train_score(R, snap, d, cols, (cal,), save=path)
            fl.append({"grouping": "G2g", "stage": "final", "cal_seed": seed, "fold": -1, "model": name, "n_features": len(cols), "fit_rows": len(d),
                       "fit_malicious": int(d.label.sum()), "fit_normal": int((d.label == 0).sum()), "cal_rows": len(cal), "val_rows": 0, "trees": bst.num_trees(), "model_sha256": sha(path)})
            fs.append(pd.DataFrame({"stage": "final_calibration", "cal_seed": seed, "fold": -1, "model": name, "row_id": cal.row_id.to_numpy(), "score": sc}))
            for t in TARGETS:
                c = snap.calibrate(sc, cal.label.to_numpy(), np.zeros(len(cal), bool), "ML", t)
                ft.append({"stage": "final", "cal_seed": seed, "fold": -1, "model": name, "target_fpr": t, "threshold": float(c["threshold"]),
                           "cal_fp": c["calibration_fp"], "cal_normal": c["calibration_normal"]})
    pd.concat(fcal).to_csv(out / "final_calibration_assignment.csv", index=False, lineterminator="\n")
    scores = pd.concat([scores] + fs, ignore_index=True); thr = pd.concat([thr, pd.DataFrame(ft)], ignore_index=True); log = pd.concat([log, pd.DataFrame(fl)], ignore_index=True)

    # G4: final model A == stage A files, thresholds == stage A lock
    okm = all(sha(out / "models" / f"A_full28_noObfNew__seed{s}.txt") == lock_ref["model_sha256"][f"full28_noObfNew__D06__seed{s}.txt"] for s in R.CAL_SEEDS)
    ref_thr = {(r["cal_seed"], r["target_fpr"]): r["threshold"] for r in lock_ref["thresholds_final"] if r["model"] == "full28_noObfNew|D06"}
    new_thr = {(r.cal_seed, r.target_fpr): r.threshold for r in thr[(thr.stage == "final") & (thr.model == "A_full28_noObfNew")].itertuples()}
    guards["G4_final_model_A_equals_stageA"] = bool(okm and ref_thr == new_thr)
    assert all(guards.values()), guards

    scores.to_csv(out / "scores_dev.csv", index=False, lineterminator="\n", float_format="%.17g")
    thr.to_csv(out / "thresholds.csv", index=False, lineterminator="\n", float_format="%.17g"); log.to_csv(out / "training_log.csv", index=False, lineterminator="\n")
    (out / "thresholds.json").write_text(json.dumps(thr.to_dict("records"), indent=0) + "\n")
    # G5: exact threshold round trip, checked on calibration data only
    TJ = pd.DataFrame(json.loads((out / "thresholds.json").read_text()))
    SCr = pd.read_csv(out / "scores_dev.csv", float_precision="round_trip").merge(X[["row_id", "label"]], on="row_id")
    bad = 0
    for r in TJ.itertuples():
        st = "final_calibration" if r.stage == "final" else "calibration"
        g = SCr[(SCr.stage == st) & (SCr.model == r.model) & (SCr.cal_seed == r.cal_seed) & (SCr.fold == r.fold) & (SCr.label == 0)]
        bad += int((g.score >= r.threshold).sum()) != r.cal_fp
    guards["G5_threshold_roundtrip_reproduces_calibration_fp"] = bad == 0
    csv_thr = pd.read_csv(out / "thresholds.csv", float_precision="round_trip")
    guards["G5_thresholds_csv_equals_json"] = bool(np.array_equal(csv_thr.threshold.to_numpy(), TJ.threshold.to_numpy()))
    assert all(guards.values()), guards
    lock = {"stage": "A", "test_read": False, "grouping": "G2g", "g2g_mapping_sha256": sha(g2g_cfg), "g2g_fold_assignment_sha256": sha(g2g_folds),
            "feature_sets": sets, "condition": "D06 (fit rows of D06 era)", "guards": guards,
            "thresholds_final": thr[thr.stage == "final"].to_dict("records"), "model_sha256": {p.name: sha(p) for p in sorted((out / "models").iterdir())},
            "cell_assignment_sha256": sha(out / "cell_assignment.csv.gz"), "thresholds_json_sha256": sha(out / "thresholds.json"), "final_calibration_assignment_sha256": sha(out / "final_calibration_assignment.csv"),
            "inputs_sha256": {"features": sha(features_csv), "run_m1m4": sha(ws / "run_m1m4.py"), "snapshot": sha(ws / "pr13_snapshot.py"),
                              "final_train": sha(ws / "final_g2f/final_train.py"), "run_compare": sha(ws / "full_compare/run_compare.py"), "script": sha(__file__),
                              "data_inputs": {n: v[0] for n, v in R.EXPECTED.items()}},
            "lightgbm_params": R.LGB_PARAMS, "rounds": R.ROUNDS, "cal_seeds": R.CAL_SEEDS, "targets": TARGETS,
            "environment": {"python": platform.python_version(), "lightgbm": lgb.__version__, "sklearn": sklearn.__version__, "pandas": pd.__version__, "numpy": np.__version__}}
    (out / "lock.json").write_text(json.dumps(lock, indent=1, default=str) + "\n"); (out / "lock.sha256").write_text(sha(out / "lock.json") + "  lock.json\n")
    print("locked", sha(out / "lock.json"), guards, round(time.time() - t0, 1))


if __name__ == "__main__":
    main()
