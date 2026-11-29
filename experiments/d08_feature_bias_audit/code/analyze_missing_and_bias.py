"""Feature missingness audit and normal-data bias check for the G2g 28-feature (A) and 27-feature (B) models.

Read-only: no training, no change to data / models / thresholds / group assignment. Stored scores and thresholds are reused;
every score/threshold CSV is read with float_precision="round_trip" (thresholds also from thresholds.json).
Inputs: recovery workspace (D08 train/test csv, X1/X3/D extraction file) and experiments/d08_g2g_f28_f27 (stage A/B outputs).
JS change: obfChangedFileCount == 0 means no added/modified JS (equals empty largestChangedJsSha1 on every malicious row).
Missingness reasons (per row x feature):
  X1: extraction_failure (extract_status=error), structural_ref_unresolvable (installHookRefFileChanged None with status ok:
      internal hook target not resolvable, by extractor rule), excluded_row (clipper 6, not in dev data), unexpected otherwise.
  obf*ChangedCode: structural_no_changed_js (obfChangedFileCount==0); structural_metric_undefined (MeanIdentLength/WhitespaceRatio
      with changed JS present); structural_no_js_package (all obf metrics blank); unexpected otherwise.
  obf*Change: structural_no_js_new (obf*New blank), structural_no_js_old (New present, Change blank for all 7 metrics),
      structural_metric_undefined (only MeanIdentLength/WhitespaceRatio blank), unexpected otherwise.
Usage: python -I -B analyze_missing_and_bias.py --ws <d08_recovery> --exp <experiments/d08_g2g_f28_f27> --out <new dir>
"""
from __future__ import annotations
import argparse, json
from pathlib import Path
import numpy as np, pandas as pd

KEY = ["package", "old_version", "new_version"]
X1 = ["installHookNewProgramCount", "installHookArgsChanged", "installHookRefFileChanged", "installHookNewExternalExecCount", "addedProcExecCallCount", "addedNetworkCallCount"]
METRICS = ["HexIdentRatio", "HexNumberRatio", "BracketAccessRatio", "EscapeDensity", "ShortIdentRatio", "MeanIdentLength", "WhitespaceRatio"]
UNDEF = {"MeanIdentLength", "WhitespaceRatio"}
PAIRS = [("nestjs-grpc", "1.3.11", "1.4.0"), ("@camstack/addon-decoder-ffmpeg", "0.1.11", "0.1.12")]
MODELS = ["A_full28_noObfNew", "B_no_interval27"]


def load_rows(ws, exp):
    tr = pd.read_csv(ws / "inputs/train.csv", dtype=str, keep_default_na=False)
    te = pd.read_csv(ws / "test_input/test.csv", dtype=str, keep_default_na=False)
    sa = pd.read_csv(ws / "inputs/split_assignment.csv", dtype=str, keep_default_na=False)
    feat = pd.read_csv(ws / "full_compare/extraction/results/features_x1x3d_d08.csv", dtype=str, keep_default_na=False)
    d06 = pd.read_csv(ws / "inputs/d06_train.csv", dtype=str, keep_default_na=False)
    d06t = pd.read_csv(ws / "full_compare/extraction/results/features_x1x3d_d08.csv", dtype=str, keep_default_na=False)
    T = pd.concat([tr.assign(dset="train"), te.assign(dset="test")], ignore_index=True)
    T = T.merge(sa[KEY + ["class", "splitGroup"]], on=KEY, how="left", validate="one_to_one")
    T = T.merge(feat[KEY + X1 + ["source", "extract_status"]], on=KEY, how="left", validate="one_to_one")
    dev = pd.read_csv(exp / "stageA/dev_rows.csv", keep_default_na=False)
    T = T.merge(dev[KEY + ["row_id", "era", "fold"]], on=KEY, how="left")
    T["era"] = np.where(T.dset == "test", np.where(T.source == "d06_saved", "D06", "new"), T.era.replace("", np.nan).fillna("excluded"))
    T["set"] = np.select([T.dset == "test", T.row_id.notna()], ["test684", "train_dev5338"], "train_excluded_clipper6")
    T["no_js_change"] = T.obfChangedFileCount == "0"
    return T


def missing_reasons(T):
    rec = []
    for rd in T.to_dict("records"):
        new_blank = {m: rd[f"obf{m}New"] == "" for m in METRICS}
        chg_blank = {m: rd[f"obf{m}Change"] == "" for m in METRICS}
        for c in X1:
            if rd[c] != "": continue
            why = ("extraction_failure" if rd["extract_status"] == "error" else "excluded_row" if rd["extract_status"] == "excluded_clipper"
                   else "structural_ref_unresolvable" if c == "installHookRefFileChanged" else "unexpected")
            rec.append({**{k: rd[k] for k in KEY + ["set", "era", "class"]}, "feature": c, "group": "X1", "reason": why})
        for m in METRICS:
            c = f"obf{m}ChangedCode"
            if rd[c] == "":
                if all(new_blank.values()) and all(chg_blank.values()): why = "structural_no_js_package"
                elif rd["obfChangedFileCount"] == "0": why = "structural_no_changed_js"
                elif m in UNDEF: why = "structural_metric_undefined"
                else: why = "unexpected"
                rec.append({**{k: rd[k] for k in KEY + ["set", "era", "class"]}, "feature": c, "group": "obf_ChangedCode", "reason": why})
            c = f"obf{m}Change"
            if rd[c] == "":
                others = [mm for mm in METRICS if mm not in UNDEF]
                if new_blank[m] and all(new_blank[mm] for mm in others): why = "structural_no_js_new"
                elif all(chg_blank[mm] for mm in others) and not all(new_blank[mm] for mm in others): why = "structural_no_js_old"
                elif m in UNDEF: why = "structural_metric_undefined"
                else: why = "unexpected"
                rec.append({**{k: rd[k] for k in KEY + ["set", "era", "class"]}, "feature": c, "group": "obf_Change", "reason": why})
    return pd.DataFrame(rec)


def main():
    ap = argparse.ArgumentParser()
    for k in ("ws", "exp", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    a = ap.parse_args(); out = a.out; out.mkdir(parents=True, exist_ok=False)
    lock = json.loads((a.exp / "stageA/lock.json").read_text()); FEATS = lock["feature_sets"]
    assert all(c in FEATS["A_full28_noObfNew"] for c in X1)
    T = load_rows(a.ws, a.exp)
    S = {}
    # ---------- 1. missingness
    MR = missing_reasons(T); MR.to_csv(out / "missing_cells.csv", index=False, lineterminator="\n")
    used = set(FEATS["A_full28_noObfNew"])
    MRu = MR[MR.feature.isin(used)]
    rows = []
    for (st, era, cl), g in T.groupby(["set", "era", "class"]):
        n = len(g); m = MRu.merge(g[KEY], on=KEY)
        rows.append({"set": st, "era": era, "class": cl, "rows": n, "rows_any_missing": int(m[KEY].drop_duplicates().shape[0]),
                     **{f"rows_missing_{rs}": int(m[m.reason == rs][KEY].drop_duplicates().shape[0]) for rs in sorted(MR.reason.unique())}})
    D = pd.DataFrame(rows); D["share_any_missing"] = D.rows_any_missing / D.rows
    D.to_csv(out / "missing_by_set_era_class.csv", index=False, lineterminator="\n")
    F = MRu.groupby(["feature", "set", "class", "reason"]).size().rename("rows").reset_index()
    F.to_csv(out / "missing_by_feature.csv", index=False, lineterminator="\n")
    S["missing_reason_totals_in_model_features"] = MRu.groupby(["set", "reason"]).size().unstack(fill_value=0).to_dict("index")
    S["unexpected_cells"] = int((MR.reason == "unexpected").sum())
    S["extraction_failure_rows"] = MR[MR.reason == "extraction_failure"][KEY + ["set", "class"]].drop_duplicates().values.tolist()
    nojs = T.groupby(["set", "class"]).no_js_change.agg(["sum", "size"]); nojs["share"] = nojs["sum"] / nojs["size"]
    S["no_js_change_share"] = {f"{i[0]}|{i[1]}": {"n": int(r["sum"]), "of": int(r["size"]), "share": round(float(r.share), 4)} for i, r in nojs.iterrows()}

    # ---------- 2. the two hard-benign pairs
    sc = pd.read_csv(a.exp / "stageA/scores_dev.csv", float_precision="round_trip")
    TH = pd.DataFrame(json.loads((a.exp / "stageA/thresholds.json").read_text()))
    ca = pd.read_csv(a.exp / "stageA/cell_assignment.csv.gz")
    fca = pd.read_csv(a.exp / "stageA/final_calibration_assignment.csv", dtype=str, keep_default_na=False)
    pair_rows, pair_feat = [], []
    for k in PAIRS:
        r = T[(T.package == k[0]) & (T.old_version == k[1]) & (T.new_version == k[2])].iloc[0]; rid = int(r.row_id)
        pair_feat.append({**dict(zip(KEY, k)), "row_id": rid, "class": r["class"], "era": r.era, "fold_G2g": int(r.fold), "extract_status": r.extract_status,
                          "source": r.source, **{c: r[c] for c in FEATS["A_full28_noObfNew"]}})
        for sd in lock["cal_seeds"]:
            for f in range(5):
                st = ca[(ca.cal_seed == sd) & (ca.fold == f) & (ca.row_id == rid)].stage.iloc[0]
                for m in MODELS:
                    s = sc[(sc.stage.isin(["validation", "calibration"])) & (sc.cal_seed == sd) & (sc.fold == f) & (sc.model == m) & (sc.row_id == rid)]
                    row = {**dict(zip(KEY, k)), "cal_seed": sd, "fold": f, "stage": st, "model": m, "score": float(s.score.iloc[0]) if len(s) else np.nan}
                    for t in lock["targets"]:
                        thr = TH[(TH.stage == "cv") & (TH.model == m) & (TH.cal_seed == sd) & (TH.fold == f) & (TH.target_fpr == t)].threshold.iloc[0]
                        row[f"flagged_{int(t*100)}pct"] = (bool(row["score"] >= thr) if len(s) else None)
                    pair_rows.append(row)
            in_cal = bool(((fca.cal_seed == str(sd)) & (fca.row_id == str(rid))).any())
            for m in MODELS:
                s = sc[(sc.stage == "final_calibration") & (sc.cal_seed == sd) & (sc.model == m) & (sc.row_id == rid)]
                row = {**dict(zip(KEY, k)), "cal_seed": sd, "fold": -1, "stage": "final_calibration" if in_cal else "final_fit_or_unused", "model": m,
                       "score": float(s.score.iloc[0]) if len(s) else np.nan}
                for t in lock["targets"]:
                    thr = TH[(TH.stage == "final") & (TH.model == m) & (TH.cal_seed == sd) & (TH.target_fpr == t)].threshold.iloc[0]
                    row[f"flagged_{int(t*100)}pct"] = (bool(row["score"] >= thr) if len(s) else None)
                pair_rows.append(row)
    pd.DataFrame(pair_feat).to_csv(out / "hb_x1_failure_pairs_features.csv", index=False, lineterminator="\n")
    pd.DataFrame(pair_rows).to_csv(out / "hb_x1_failure_pairs_assignment_scores.csv", index=False, lineterminator="\n", float_format="%.17g")

    # ---------- 3. normal-data bias
    T["ndc"] = pd.to_numeric(T.newDependencyCount); T["isa"] = T.installScriptAdded == "True"; T["nda"] = T.newDependencyAdded == "True"
    T["sea"] = T.scriptEntryAdded == "True"; T["interval_days"] = pd.to_numeric(T.updateInterval) / 86400
    conds = {"C1_ndc1_nojs_noinstall(requested)": (T.ndc == 1) & T.no_js_change & ~T.isa,
             "C2_ndc_ge1_nojs_noinstall(C5 mtype rule)": T.nda & T.no_js_change & ~T.isa,
             "C3_ndc1_nojs_noinstall_noscriptentry": (T.ndc == 1) & T.no_js_change & ~T.isa & ~T.sea,
             "C4_ndc_ge1_nojs": T.nda & T.no_js_change}
    for c, m in conds.items(): T[c] = m
    V = sc[sc.stage == "validation"].merge(T[["row_id", "class", "splitGroup"] + list(conds)], on="row_id")
    V = V.merge(TH[TH.stage == "cv"][["cal_seed", "fold", "model", "target_fpr", "threshold"]], on=["cal_seed", "fold", "model"])
    tsc = pd.read_csv(a.exp / "stageB/test_scores.csv", dtype={"old_version": str, "new_version": str}, keep_default_na=False, float_precision="round_trip")
    tsc["score"] = tsc.score.astype(float)
    Tt = tsc.merge(T[T.set == "test684"][KEY + list(conds)], on=KEY).merge(TH[TH.stage == "final"][["cal_seed", "model", "target_fpr", "threshold"]], on=["cal_seed", "model"])
    out_rows = []
    for setname, X in (("validation_G2g_CV", V), ("test684", Tt)):
        X = X.assign(flag=X.score >= X.threshold)
        for c in conds:
            for (m, sd, t), g in X.groupby(["model", "cal_seed", "target_fpr"]):
                for cl, mask in (("all_normal", g["class"] != "malicious"), ("benign", g["class"] == "benign"), ("hard_benign", g["class"] == "hard_benign"),
                                 ("malicious", g["class"] == "malicious"), ("mastra_malicious", g.splitGroup == "mastra-easy-day-js_2026-06")):
                    for inside in (True, False):
                        h = g[mask & (g[c] == inside)]
                        out_rows.append({"set": setname, "condition": c, "in_condition": inside, "class": cl, "model": m, "cal_seed": sd, "target_fpr": t,
                                         "n": len(h), "flagged": int(h.flag.sum()), "rate": float(h.flag.mean()) if len(h) else np.nan})
    B = pd.DataFrame(out_rows); B.to_csv(out / "bias_flag_rates_by_seed.csv", index=False, lineterminator="\n")
    Bm = B.groupby(["set", "condition", "in_condition", "class", "model", "target_fpr"]).agg(n=("n", "first"), flagged_mean=("flagged", "mean"), rate_mean=("rate", "mean")).reset_index()
    Bm.to_csv(out / "bias_flag_rates_mean.csv", index=False, lineterminator="\n")
    # population counts and updateInterval
    pop = []
    for c in conds:
        for (st, cl), g in T[T.set != "train_excluded_clipper6"].groupby(["set", "class"]):
            for inside in (True, False):
                h = g[g[c] == inside]; q = h.interval_days.quantile([.1, .25, .5, .75, .9]) if len(h) else pd.Series([np.nan] * 5, index=[.1, .25, .5, .75, .9])
                pop.append({"condition": c, "set": st, "class": cl, "in_condition": inside, "n": len(h), "era_D06": int((h.era == "D06").sum()),
                            **{f"interval_days_p{int(k*100)}": float(v) for k, v in q.items()}, "interval_days_mean": float(h.interval_days.mean()) if len(h) else np.nan})
    pd.DataFrame(pop).to_csv(out / "bias_population_interval.csv", index=False, lineterminator="\n")
    # ---------- 1b. reconciliation, exclusivity, scope
    allf = FEATS["A_full28_noObfNew"]
    rec = []
    for c in allf:
        for st in ["train_dev5338", "test684", "train_excluded_clipper6"]:
            raw = int((T[T.set == st][c].astype(str) == "").sum()); cls = int(((MR.feature == c) & (MR.set == st)).sum())
            rec.append({"feature": c, "set": st, "blank_cells_raw": raw, "cells_classified": cls, "match": raw == cls,
                        **{f"reason_{r}": int(((MR.feature == c) & (MR.set == st) & (MR.reason == r)).sum()) for r in sorted(MR.reason.unique())}})
    RC = pd.DataFrame(rec); RC.to_csv(out / "missing_reconciliation_by_feature.csv", index=False, lineterminator="\n")
    S["reconciliation_all_match"] = bool(RC.match.all()); S["cells_each_have_exactly_one_reason"] = bool(not MR.duplicated(KEY + ["feature"]).any())
    # row-level exclusive patterns (a row can carry several cell reasons -> report the exact combination)
    pat = MRu.groupby(KEY + ["set"]).reason.agg(lambda r: "+".join(sorted(set(r)))).rename("pattern").reset_index()
    PT = pat.merge(T[KEY + ["era", "class"]], on=KEY).groupby(["set", "era", "class", "pattern"]).size().rename("rows").reset_index()
    PT.to_csv(out / "missing_row_patterns_exclusive.csv", index=False, lineterminator="\n")
    S["row_patterns_exclusive_totals"] = PT.groupby(["set", "pattern"]).rows.sum().unstack(fill_value=0).to_dict("index")
    # analysis scope vs training/evaluation use
    dev = T[T.set == "train_dev5338"]
    S["scope"] = {"analysed_rows_total": len(T), "train_dev5338": len(dev), "test684": int((T.set == "test684").sum()),
                  "excluded_clipper6_not_in_dev": int((T.set == "train_excluded_clipper6").sum()),
                  "dev_D06_era_rows_eligible_for_fit_or_calibration": int((dev.era == "D06").sum()),
                  "dev_D06_era_by_class": dev[dev.era == "D06"]["class"].value_counts().to_dict(),
                  "dev_new_era_malicious_validation_only": int((dev.era == "new").sum()),
                  "note": "D06 condition: models fit only on D06-era fit rows; calibration is normal-only (all normals are D06 era); new D08 malicious rows enter only as Validation; Test only as final evaluation."}
    x1_raw = {c: {st: int((T[T.set == st][c] == "").sum()) for st in ["train_dev5338", "train_excluded_clipper6", "test684"]} for c in X1}
    S["x1_blank_cells_by_set"] = x1_raw
    # plan: prevalence of the four mutually exclusive groups among existing normals (for feasibility)
    N = T[(T["class"] != "malicious") & (T.set != "train_excluded_clipper6")].copy()
    c1 = N.interval_days >= 90; c2 = (N.ndc == 1) & N.no_js_change & ~N.isa
    N["plan_group"] = np.select([c1 & ~c2, ~c1 & c2, c1 & c2], ["A_interval_only", "B_pattern_only", "C_both"], "D_neither")
    PG = N.groupby(["plan_group", "class"]).size().unstack(fill_value=0); PG["total"] = PG.sum(axis=1); PG["share_of_normals"] = PG.total / len(N)
    PG.to_csv(out / "plan_group_prevalence_existing_normals.csv", lineterminator="\n")
    S["plan_group_prevalence_existing_normals"] = {g: {"n": int(r.total), "share": round(float(r.share_of_normals), 4)} for g, r in PG.iterrows()}
    C1rows = T[(T["class"] != "malicious") & (T.set != "train_excluded_clipper6") & (T.ndc == 1) & T.no_js_change & ~T.isa]
    C1rows[KEY + ["set", "class", "updateType", "interval_days"]].to_csv(out / "bias_C1_normal_pairs.csv", index=False, lineterminator="\n")
    (out / "summary.json").write_text(json.dumps(S, indent=1, default=str) + "\n")
    print(json.dumps(S, indent=1, default=str)[:4000])


if __name__ == "__main__":
    main()
