"""D08 G2g 10 calibration-seed stability, STAGE A (Test never read). Pre-registered in experiments/d08_plans/SEED10_PLAN.md.

Same data, G2g folds, features (A = full28_noObfNew, B = no_interval27), D06 training condition, PR #13 LightGBM parameters
(LightGBM seed fixed), 200 rounds and PR #13 calibrate (ML, FPR 1/3/5 %) as experiments/d08_g2g_f28_f27; only the list of
calibration seeds changes. The preparation and training functions are imported from that experiment's run_f28_f27.py.
Order: the two existing seeds are trained first and must reproduce d08_g2g_f28_f27/stageA bit for bit (G6) before the
eight new seeds are run. Output files keep the d08_g2g_f28_f27 layout so its eval_f28_f27.py runs unchanged as stage B.
Guards: G1 (prepare with G2f == final_train.prepare), G2 (G2g folds/components == d08_g2g_recovery), G3 (model A under
G2f folds == exp/d08-full-model-compare stage A CV scores), G4 (final model A for the two existing seeds == that stage A),
G5 (thresholds read back exactly reproduce every calibration FP), G6 (existing two seeds == d08_g2g_f28_f27 stage A:
models, thresholds, CV/final scores, cell and final-calibration assignments), G7 (every calibration set is normal-only and
shares no component with its fit set).
Usage: python -I -B run_seed10.py --ws <d08_recovery> --g2g <experiments/d08_g2g_recovery> --f28 <experiments/d08_g2g_f28_f27> --out <new dir>
"""
from __future__ import annotations
import argparse, gzip, hashlib, importlib.util, json, platform, sys, time
from pathlib import Path
import numpy as np, pandas as pd, lightgbm as lgb, sklearn

SEEDS_EXISTING = [20261109, 20261110]
SEEDS_NEW = [20261111, 20261112, 20261113, 20261114, 20261115, 20261116, 20261117, 20261118]
SEEDS = SEEDS_EXISTING + SEEDS_NEW
TARGETS = [0.01, 0.03, 0.05]


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def sha_bytes(b): return hashlib.sha256(b).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def cells(R, snap, RF, X, sets, seeds, out, guards_g7):
    """Same computation as run_f28_f27.run_cv plus final models; also records CV model hashes and the G7 checks."""
    scores, thr, log, assign, fcal = [], [], [], [], []
    for seed in seeds:
        for f in range(5):
            val, rest = X[X.fold == f], X[X.fold != f]
            is_cal = R.normal_only_calibration(rest, seed + f); cal, fit = rest[is_cal], rest[~is_cal]
            d = fit[fit.era == "D06"]
            guards_g7.append(bool((cal.label == 0).all() and not set(cal.component) & set(fit.component)))
            assign.append(pd.DataFrame({"cal_seed": seed, "fold": f, "row_id": X.row_id.to_numpy(),
                                        "stage": np.select([X.fold == f, X.row_id.isin(cal.row_id), X.row_id.isin(d.row_id)], ["validation", "calibration", "fit"], "unused_fit_non_D06")}))
            for name, cols in sets.items():
                bst, (sc, sv) = RF.train_score(R, snap, d, cols, (cal, val))
                log.append({"grouping": "G2g", "stage": "cv", "cal_seed": seed, "fold": f, "model": name, "n_features": len(cols), "fit_rows": len(d),
                            "fit_malicious": int(d.label.sum()), "fit_normal": int((d.label == 0).sum()), "cal_rows": len(cal), "val_rows": len(val),
                            "trees": bst.num_trees(), "model_sha256": sha_bytes(bst.model_to_string().encode())})
                scores.append(pd.DataFrame({"stage": "calibration", "cal_seed": seed, "fold": f, "model": name, "row_id": cal.row_id.to_numpy(), "score": sc}))
                scores.append(pd.DataFrame({"stage": "validation", "cal_seed": seed, "fold": f, "model": name, "row_id": val.row_id.to_numpy(), "score": sv}))
                for t in TARGETS:
                    c = snap.calibrate(sc, cal.label.to_numpy(), np.zeros(len(cal), bool), "ML", t)
                    thr.append({"stage": "cv", "cal_seed": seed, "fold": f, "model": name, "target_fpr": t, "threshold": float(c["threshold"]),
                                "cal_fp": c["calibration_fp"], "cal_normal": c["calibration_normal"]})
        is_cal = R.normal_only_calibration(X, seed); cal, fit = X[is_cal], X[~is_cal]; d = fit[fit.era == "D06"]
        guards_g7.append(bool((cal.label == 0).all() and not set(cal.component) & set(fit.component)))
        fcal.append(cal[R.KEY + ["row_id", "class"]].assign(cal_seed=seed))
        for name, cols in sets.items():
            path = out / "models" / f"{name}__seed{seed}.txt"
            bst, (sc,) = RF.train_score(R, snap, d, cols, (cal,), save=path)
            log.append({"grouping": "G2g", "stage": "final", "cal_seed": seed, "fold": -1, "model": name, "n_features": len(cols), "fit_rows": len(d),
                        "fit_malicious": int(d.label.sum()), "fit_normal": int((d.label == 0).sum()), "cal_rows": len(cal), "val_rows": 0,
                        "trees": bst.num_trees(), "model_sha256": sha(path)})
            scores.append(pd.DataFrame({"stage": "final_calibration", "cal_seed": seed, "fold": -1, "model": name, "row_id": cal.row_id.to_numpy(), "score": sc}))
            for t in TARGETS:
                c = snap.calibrate(sc, cal.label.to_numpy(), np.zeros(len(cal), bool), "ML", t)
                thr.append({"stage": "final", "cal_seed": seed, "fold": -1, "model": name, "target_fpr": t, "threshold": float(c["threshold"]),
                            "cal_fp": c["calibration_fp"], "cal_normal": c["calibration_normal"]})
    return (pd.concat(scores, ignore_index=True), pd.DataFrame(thr), pd.DataFrame(log), pd.concat(assign, ignore_index=True), pd.concat(fcal, ignore_index=True))


def main():
    ap = argparse.ArgumentParser()
    for k in ("ws", "g2g", "f28", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    a = ap.parse_args(); ws, out = a.ws, a.out
    out.mkdir(parents=True, exist_ok=False); (out / "models").mkdir()
    R = load(ws / "run_m1m4.py", "run_m1m4"); assert sha(ws / "pr13_snapshot.py") == R.SNAPSHOT_SHA256
    snap = load(ws / "pr13_snapshot.py", "snap"); FT = load(ws / "final_g2f/final_train.py", "final_train")
    RC = load(ws / "full_compare/run_compare.py", "run_compare"); RF = load(a.f28 / "code/run_f28_f27.py", "run_f28_f27")
    stA = ws / "full_compare/stageA"; lock_ref = json.loads((stA / "lock.json").read_text())
    f28A = a.f28 / "stageA"; lock28 = json.loads((f28A / "lock.json").read_text())
    assert sha(f28A / "lock.json") == (f28A / "lock.sha256").read_text().split()[0] and lock28["inputs_sha256"]["script"] == sha(a.f28 / "code/run_f28_f27.py")
    features_csv = ws / "full_compare/extraction/results/features_x1x3d_d08.csv"; assert sha(features_csv) == lock_ref["inputs_sha256"]["features"]
    t0 = time.time(); G = {}; g7 = []
    # G1, G3 (identical to run_f28_f27)
    X_ref, _, _ = FT.prepare(snap); X_f, F29 = RF.prepare(R, snap, ws, ws / "g2f/config/merge_G2f.json")
    G["G1_prepare_G2f_equals_final_train_prepare"] = bool(X_f.equals(X_ref))
    S = RC.feature_sets(F29); A = S["full28_noObfNew"]
    sets = {"A_full28_noObfNew": A, "B_no_interval27": [c for c in A if c != "updateInterval"]}
    assert sets == lock28["feature_sets"]
    Xf = RF.add_features(X_f, R, snap, features_csv, RC.X1)
    scG2f, _, _, _ = RF.run_cv(R, snap, Xf, {"A_full28_noObfNew": A}, SEEDS_EXISTING, "G2f")
    tmp = out / "_g3.csv"; scG2f.to_csv(tmp, index=False, lineterminator="\n"); scG2f = pd.read_csv(tmp); tmp.unlink()
    ref = pd.read_csv(stA / "scores_dev.csv.gz"); ref = ref[ref.stage.isin(["calibration", "validation"]) & (ref.model == "full28_noObfNew|D06")]
    k = ["cal_seed", "fold", "stage", "row_id"]; n_, r_ = scG2f.sort_values(k), ref.sort_values(k)
    G["G3_cv_G2f_model_A_equals_full_compare_stageA"] = bool(len(n_) == len(r_) and np.array_equal(n_[k].to_numpy(), r_[k].to_numpy()) and np.array_equal(n_.score.to_numpy(), r_.score.to_numpy()))
    # G2
    X_g, _ = RF.prepare(R, snap, ws, a.g2g / "mappings/merge_G2g.json"); X = RF.add_features(X_g, R, snap, features_csv, RC.X1)
    fa = pd.read_csv(a.g2g / "folds/fold_assignment.csv")
    G["G2_folds_equal_g2g_recovery"] = bool((X.set_index("row_id").fold.loc[fa.row_id].to_numpy() == fa.fold.to_numpy()).all()
                                            and (X.set_index("row_id").component.loc[fa.row_id].to_numpy() == fa.component.to_numpy()).all())
    assert G["G1_prepare_G2f_equals_final_train_prepare"] and G["G2_folds_equal_g2g_recovery"] and G["G3_cv_G2f_model_A_equals_full_compare_stageA"], G
    shutil_dev = pd.read_csv(f28A / "dev_rows.csv", keep_default_na=False)
    shutil_dev.to_csv(out / "dev_rows.csv", index=False, lineterminator="\n")   # same rows/columns, P already sanitised
    # ---- existing two seeds first, G6 before anything else
    sc1, th1, lg1, as1, fc1 = cells(R, snap, RF, X, sets, SEEDS_EXISTING, out, g7)
    tmp = out / "_g6.csv"; sc1.to_csv(tmp, index=False, lineterminator="\n", float_format="%.17g"); sc1r = pd.read_csv(tmp, float_precision="round_trip"); tmp.unlink()
    ref_sc = pd.read_csv(f28A / "scores_dev.csv", float_precision="round_trip")
    ref_th = pd.DataFrame(json.loads((f28A / "thresholds.json").read_text()))
    with gzip.open(f28A / "cell_assignment.csv.gz", "rt") as fh: ref_as = pd.read_csv(fh)
    ref_fc = pd.read_csv(f28A / "final_calibration_assignment.csv", dtype=str, keep_default_na=False)
    ks = ["stage", "cal_seed", "fold", "model", "row_id"]; kt = ["stage", "cal_seed", "fold", "model", "target_fpr"]
    g6 = {"scores": bool(np.array_equal(sc1r.sort_values(ks)[ks + ["score"]].to_numpy(), ref_sc.sort_values(ks)[ks + ["score"]].to_numpy())),
          "thresholds": bool(np.array_equal(th1.sort_values(kt)[th1.columns].to_numpy(), ref_th.sort_values(kt)[th1.columns].to_numpy())),   # same rows, exact values (order differs)
          "cell_assignment": bool(as1.reset_index(drop=True).equals(ref_as.reset_index(drop=True))),
          "final_calibration_assignment": bool(fc1.astype(str).reset_index(drop=True).equals(ref_fc[fc1.columns].astype(str).reset_index(drop=True))),
          "model_files": all(sha(out / "models" / n) == h for n, h in lock28["model_sha256"].items())}
    G["G6_existing_seeds_equal_d08_g2g_f28_f27"] = g6
    okm = all(sha(out / "models" / f"A_full28_noObfNew__seed{s}.txt") == lock_ref["model_sha256"][f"full28_noObfNew__D06__seed{s}.txt"] for s in SEEDS_EXISTING)
    ref_thr = {(r["cal_seed"], r["target_fpr"]): r["threshold"] for r in lock_ref["thresholds_final"] if r["model"] == "full28_noObfNew|D06"}
    new_thr = {(r.cal_seed, r.target_fpr): r.threshold for r in th1[(th1.stage == "final") & (th1.model == "A_full28_noObfNew")].itertuples()}
    G["G4_final_model_A_equals_full_compare_stageA"] = bool(okm and ref_thr == new_thr)
    assert all(g6.values()) and G["G4_final_model_A_equals_full_compare_stageA"], G
    print(f"existing seeds reproduced (G4, G6) {time.time() - t0:.0f}s", flush=True)
    # ---- eight new seeds
    sc2, th2, lg2, as2, fc2 = cells(R, snap, RF, X, sets, SEEDS_NEW, out, g7)
    print(f"new seeds done {time.time() - t0:.0f}s", flush=True)
    G["G7_calibration_normal_only_and_disjoint"] = bool(all(g7)); G["G7_cells_checked"] = len(g7)
    scores = pd.concat([sc1, sc2], ignore_index=True); thr = pd.concat([th1, th2], ignore_index=True); log = pd.concat([lg1, lg2], ignore_index=True)
    assign = pd.concat([as1, as2], ignore_index=True); fcal = pd.concat([fc1, fc2], ignore_index=True)
    scores.to_csv(out / "scores_dev.csv", index=False, lineterminator="\n", float_format="%.17g")
    thr.to_csv(out / "thresholds.csv", index=False, lineterminator="\n", float_format="%.17g"); log.to_csv(out / "training_log.csv", index=False, lineterminator="\n")
    (out / "thresholds.json").write_text(json.dumps(thr.to_dict("records"), indent=0) + "\n")
    fcal.to_csv(out / "final_calibration_assignment.csv", index=False, lineterminator="\n")
    with open(out / "cell_assignment.csv.gz", "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        gz.write(assign.to_csv(index=False, lineterminator="\n").encode())
    # G5
    TJ = pd.DataFrame(json.loads((out / "thresholds.json").read_text()))
    SCr = pd.read_csv(out / "scores_dev.csv", float_precision="round_trip").merge(X[["row_id", "label"]], on="row_id")
    bad = 0
    for (st, m, sd, f), g in SCr[SCr.label == 0].groupby(["stage", "model", "cal_seed", "fold"]):
        if st == "validation": continue
        tst = "final" if st == "final_calibration" else "cv"
        for r in TJ[(TJ.stage == tst) & (TJ.model == m) & (TJ.cal_seed == sd) & (TJ.fold == f)].itertuples():
            bad += int((g.score >= r.threshold).sum()) != r.cal_fp
    G["G5_threshold_roundtrip_reproduces_calibration_fp"] = bad == 0
    G["G5_thresholds_csv_equals_json"] = bool(np.array_equal(pd.read_csv(out / "thresholds.csv", float_precision="round_trip").threshold.to_numpy(), TJ.threshold.to_numpy()))
    flat = {k: (all(v.values()) if isinstance(v, dict) else v) for k, v in G.items() if k != "G7_cells_checked"}
    assert all(flat.values()), G
    lock = {"stage": "A", "test_read": False, "grouping": "G2g", "pre_registration": "experiments/d08_plans/SEED10_PLAN.md",
            "cal_seeds": SEEDS, "cal_seeds_existing": SEEDS_EXISTING, "cal_seeds_new": SEEDS_NEW, "feature_sets": sets, "condition": "D06 (fit rows of D06 era)",
            "guards": flat, "guard_details": G, "thresholds_final": thr[thr.stage == "final"].to_dict("records"),
            "model_sha256": {p.name: sha(p) for p in sorted((out / "models").iterdir())}, "thresholds_json_sha256": sha(out / "thresholds.json"),
            "cell_assignment_sha256": sha(out / "cell_assignment.csv.gz"), "final_calibration_assignment_sha256": sha(out / "final_calibration_assignment.csv"),
            "inputs_sha256": {"features": sha(features_csv), "run_m1m4": sha(ws / "run_m1m4.py"), "snapshot": sha(ws / "pr13_snapshot.py"),
                              "final_train": sha(ws / "final_g2f/final_train.py"), "run_compare": sha(ws / "full_compare/run_compare.py"),
                              "run_f28_f27": sha(a.f28 / "code/run_f28_f27.py"), "f28_lock": sha(f28A / "lock.json"), "script": sha(__file__),
                              "g2g_mapping": sha(a.g2g / "mappings/merge_G2g.json"), "g2g_folds": sha(a.g2g / "folds/fold_assignment.csv")},
            "lightgbm_params": R.LGB_PARAMS, "rounds": R.ROUNDS, "targets": TARGETS,
            "environment": {"python": platform.python_version(), "lightgbm": lgb.__version__, "sklearn": sklearn.__version__, "pandas": pd.__version__, "numpy": np.__version__}}
    (out / "lock.json").write_text(json.dumps(lock, indent=1, default=str) + "\n"); (out / "lock.sha256").write_text(sha(out / "lock.json") + "  lock.json\n")
    print("locked", sha(out / "lock.json"), flat, round(time.time() - t0, 1))


if __name__ == "__main__":
    main()
