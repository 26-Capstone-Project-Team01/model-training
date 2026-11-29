"""D08 G2g 28 vs 27 features, STAGE B: Validation (G2g CV OOF, CV thresholds) and one-shot D08 Test-684 with the stage-A lock.
Thresholds come only from stage A (exact values from thresholds.json, checked against the lock); nothing is re-estimated or tuned on Test. D08 Test was already used by earlier D08 runs,
so Test numbers are development evaluations. Metric definitions are those of exp/d08-full-model-compare eval_compare.py.
Extra breakdowns: campaign recall (+Wilson CI), JS-change subsets (malicious rows; JS change = largestChangedJsSha1 non-empty),
Test mastra-excluded recall, per-pair detection for mastra-easy-day-js and rspack-vant, and Validation macro recall under the
45-pair labelling of the earlier record (rand-user-agent 1.0.110 as individuals_case) to separate labelling from prediction effects.
Usage: python -I -B eval_f28_f27.py --ws <d08_recovery> --run <stage A dir> --out <new dir>
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, sys, time
from pathlib import Path
import numpy as np, pandas as pd, lightgbm as lgb

TEST_SHA256 = "21a7c19ea5b5128f69ee4d253db138726bac3c74eeb92d52f87dde94219e45ea"
RUA110 = ("rand-user-agent", "1.0.109", "1.0.110")


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def js_recall(frame, sel):
    mal = (frame["class"] == "malicious").to_numpy(); js = (frame.largestChangedJsSha1 != "").to_numpy(); out = {}
    for name, mask in (("js_changed", mal & js), ("no_js_change", mal & ~js)):
        out[f"recall_{name}"] = float(sel[mask].mean()) if mask.any() else np.nan; out[f"n_{name}"] = int(mask.sum())
    return out


def main():
    ap = argparse.ArgumentParser()
    for k in ("ws", "run", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    a = ap.parse_args(); ws = a.ws
    R = load(ws / "run_m1m4.py", "run_m1m4"); snap = load(ws / "pr13_snapshot.py", "snap"); FT = load(ws / "final_g2f/final_train.py", "final_train")
    E = load(ws / "full_compare/eval_compare.py", "eval_compare")                     # metrics(), wilson(), mtype-free helpers
    lock_sha = (a.run / "lock.sha256").read_text().split()[0]; assert sha(a.run / "lock.json") == lock_sha, "stage A lock mismatch"
    lock = json.loads((a.run / "lock.json").read_text()); assert lock["test_read"] is False and all(lock["guards"].values())
    for n, h in lock["model_sha256"].items(): assert sha(a.run / "models" / n) == h, n
    assert lock.get("thresholds_json_sha256") == sha(a.run / "thresholds.json")
    out = a.out; out.mkdir(parents=True, exist_ok=False); t0 = time.time()
    TH = pd.DataFrame(json.loads((a.run / "thresholds.json").read_text())); dev = pd.read_csv(a.run / "dev_rows.csv", keep_default_na=False)
    dev["splitGroup_45"] = dev.splitGroup
    dev.loc[(dev.package == RUA110[0]) & (dev.old_version == RUA110[1]) & (dev.new_version == RUA110[2]), "splitGroup_45"] = "individuals_case"
    assert (dev.splitGroup != dev.splitGroup_45).sum() == 1

    # ---------------- Validation
    SC = pd.read_csv(a.run / "scores_dev.csv", float_precision="round_trip")
    V = SC[SC.stage == "validation"].merge(dev[["row_id", "class", "splitGroup", "splitGroup_45", "P", "largestChangedJsSha1"]], on="row_id")
    rows, camp = [], []
    for (m, sd), g in V.groupby(["model", "cal_seed"]):
        for t in lock["targets"]:
            th = TH[(TH.stage == "cv") & (TH.model == m) & (TH.cal_seed == sd) & (TH.target_fpr == t)].set_index("fold").threshold
            d = g.score.to_numpy() - g.fold.map(th).to_numpy()
            mm, cc = E.metrics(g, d, 0.0)
            mm["PR_AUC"] = float(E.average_precision_score(g["class"] == "malicious", g.score)); mm["ROC_AUC"] = float(E.roc_auc_score(g["class"] == "malicious", g.score))
            m45, _ = E.metrics(g.assign(splitGroup=g.splitGroup_45), d, 0.0)
            rows.append({"set": "validation_G2g_CV", "model": m, "cal_seed": sd, "target_fpr": t, **mm, "macro_campaign_recall_45label": m45["macro_campaign_recall"],
                         **js_recall(g, d >= 0)})
            camp += [{"set": "validation_G2g_CV", "model": m, "cal_seed": sd, "target_fpr": t, **c} for c in cc]

    # ---------------- Test (one shot, locked thresholds)
    test_csv = ws / "test_input/test.csv"; assert sha(test_csv) == TEST_SHA256
    te = pd.read_csv(test_csv, dtype=str, keep_default_na=False); assert len(te) == 684
    sa = pd.read_csv(R.INP / "split_assignment.csv", dtype=str, keep_default_na=False); gr = pd.read_csv(R.INP / "malicious_pair_groups.csv", dtype=str, keep_default_na=False)
    te = te.merge(sa[R.KEY + ["class", "splitGroup", "split"]], on=R.KEY, how="left", validate="one_to_one"); assert (te.split == "test").all()
    te = te.merge(gr[R.KEY + ["largestChangedJsSha1", "changedJsSetSha1", "addedDependencies", "addedInstallHooks"]], on=R.KEY, how="left").fillna("")
    te["label"] = te.label.astype(int); te["P"] = te.apply(R.payload_key, axis=1)
    feat = pd.read_csv(ws / "full_compare/extraction/results/features_x1x3d_d08.csv", dtype={"old_version": str, "new_version": str})
    assert sha(ws / "full_compare/extraction/results/features_x1x3d_d08.csv") == lock["inputs_sha256"]["features"]
    feat = feat[feat.split == "test"].drop(columns="split")
    cols_all = sorted({c for v in lock["feature_sets"].values() for c in v})
    Xt = te.copy()
    for c in cols_all:
        if c in Xt.columns and c != "updateType": Xt[c] = pd.to_numeric(Xt[c].replace({"True": "1", "False": "0", "": np.nan}))
    xcols = [c for c in feat.columns if c not in R.KEY + ["source", "extract_status", "error_stage"]]
    Xt = Xt.merge(feat[R.KEY + xcols + ["source", "extract_status"]], on=R.KEY, how="left", validate="one_to_one")
    Xt["subset"] = np.where(Xt.source == "d06_saved", "test674", "new10")
    assert (Xt.subset == "test674").sum() == 674 and (Xt.subset == "new10").sum() == 10
    # Train/Test disjointness with jointly computed components (PR #13 check), using the G2f-prepared dev data as earlier runs did
    Xd, _, _ = FT.prepare(snap)
    both = pd.concat([Xd.assign(_side="dev"), Xt.assign(_side="test")], ignore_index=True)
    cf = both[["package", "label", "splitGroup", "largestChangedJsSha1", "changedJsSetSha1", "class"]].copy()
    cf.loc[cf.label == 0, ["splitGroup", "largestChangedJsSha1", "changedJsSetSha1"]] = ""
    both["component"] = snap.components(cf)
    chk = lambda d: d.assign(splitGroup=d.splitGroup.where(d.label == 1, ""), largestChangedJsSha1=d.largestChangedJsSha1.where(d.label == 1, ""),
                             changedJsSetSha1=d.changedJsSetSha1.where(d.label == 1, ""))
    snap.check_disjoint(chk(both[both._side == "dev"]), chk(both[both._side == "test"]))
    masks = {"test684": np.ones(len(Xt), bool), "test674": (Xt.subset == "test674").to_numpy(), "new10": (Xt.subset == "new10").to_numpy(),
             "test684_excl_mastra": (Xt.splitGroup != "mastra-easy-day-js_2026-06").to_numpy()}
    tscores, pairs = [], []
    for sd in lock["cal_seeds"]:
        for m, cols in lock["feature_sets"].items():
            b = lgb.Booster(model_file=str(a.run / "models" / f"{m}__seed{sd}.txt"))
            s = b.predict(snap.feature_matrix(Xt, cols, "M_full"), num_threads=2)
            tscores.append(pd.DataFrame({"cal_seed": sd, "model": m, **{k: Xt[k] for k in R.KEY}, "class": Xt["class"], "splitGroup": Xt.splitGroup,
                                         "subset": Xt.subset, "js_changed": (Xt.largestChangedJsSha1 != "").astype(int), "score": s}))
            for t in lock["targets"]:
                thr = TH[(TH.stage == "final") & (TH.model == m) & (TH.cal_seed == sd) & (TH.target_fpr == t)].threshold.iloc[0]
                for subset, mask in masks.items():
                    mm, cc = E.metrics(Xt[mask], s[mask], thr)
                    rows.append({"set": subset, "model": m, "cal_seed": sd, "target_fpr": t, "threshold": thr, **mm, **js_recall(Xt[mask], s[mask] >= thr),
                                 "exceeds_target": bool(mm["fpr_all_normal"] > t + 1e-12) if subset not in ("new10",) else None})
                    if subset == "test684": camp += [{"set": subset, "model": m, "cal_seed": sd, "target_fpr": t, **c} for c in cc]
                foc = Xt.splitGroup.isin(["mastra-easy-day-js_2026-06", "rspack-vant_2024-12"]).to_numpy()
                pairs.append(pd.DataFrame({"model": m, "cal_seed": sd, "target_fpr": t, **{k: Xt.loc[foc, k].to_numpy() for k in R.KEY},
                                           "splitGroup": Xt.splitGroup[foc].to_numpy(), "js_changed": (Xt.largestChangedJsSha1[foc] != "").astype(int).to_numpy(),
                                           "score": s[foc], "threshold": thr, "detected": (s[foc] >= thr).astype(int)}))
    ALL = pd.DataFrame(rows); ALL.to_csv(out / "metrics_by_seed.csv", index=False, lineterminator="\n")
    num = [c for c in ALL.columns if c not in ("set", "model", "cal_seed", "target_fpr", "exceeds_target", "threshold")]
    agg = ALL.groupby(["set", "model", "target_fpr"])[num].agg(["mean", "std"]); agg.columns = [f"{x}_{y}" for x, y in agg.columns]
    agg.reset_index().to_csv(out / "metrics_mean_std.csv", index=False, lineterminator="\n")
    pd.DataFrame(camp).to_csv(out / "campaign_recall.csv", index=False, lineterminator="\n")
    pd.concat(pairs).to_csv(out / "mastra_rspack_pairs.csv", index=False, lineterminator="\n", float_format="%.17g")
    pd.concat(tscores).to_csv(out / "test_scores.csv", index=False, lineterminator="\n", float_format="%.17g")
    (out / "eval_log.json").write_text(json.dumps({"stage_A_lock_sha256": lock_sha, "test_sha256": TEST_SHA256, "test_is_development_evaluation": True,
        "thresholds_reestimated": False, "disjoint_check": "PR #13 check_disjoint passed", "script_sha256": sha(__file__), "elapsed_s": round(time.time() - t0, 1)}, indent=1) + "\n")
    print("done", round(time.time() - t0, 1))


if __name__ == "__main__":
    main()
