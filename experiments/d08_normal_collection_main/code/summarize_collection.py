"""Summarise the main normal collection (PLAN.md 7, 11). No model is loaded and no score is computed.

Inputs: <run>/attempts.csv, collect_stats.json; the trial pairs (overlap only). Outputs (to --out):
  pairs.csv            kept pairs: key, group, provenance, 29 training features + X1 6, normal-check record (hashes/classes only)
  excluded_held.csv    excluded or held attempts: key, tried group, reasons, check record (no code, no hook text)
  attempts_all.csv     every stage-2 attempt (same columns as attempts.csv; already hash-only)
  summary.json         counts by group, outcome, reason, feature validation, normal-check validation, overlap with trial
Usage: python -I -B summarize_collection.py --run <dir> --trial <trial_pairs.csv> --out <dir>
"""
from __future__ import annotations
import argparse, json, math
from pathlib import Path
import pandas as pd

KEY = ["package", "old_version", "new_version"]
PJ = ["installScriptPresent", "installScriptAdded", "scriptEntryAdded", "newDependencyAdded", "newDependencyCount", "updateType", "updateInterval"]
OBF_KINDS = ["HexIdentRatio", "HexNumberRatio", "BracketAccessRatio", "EscapeDensity", "ShortIdentRatio", "MeanIdentLength", "WhitespaceRatio"]
OBF = ["obfChangedFileCount"] + [f"obf{k}{s}" for k in OBF_KINDS for s in ("New", "Change", "ChangedCode")]
X1 = ["installHookNewProgramCount", "installHookArgsChanged", "installHookRefFileChanged", "installHookNewExternalExecCount", "addedProcExecCallCount", "addedNetworkCallCount"]
MODEL_A = PJ + [c for c in OBF if not c.endswith("New")] + X1          # 28 = full28_noObfNew
CHECK = ["osv_mal_old", "osv_mal_new", "ossf_mal_old", "ossf_mal_new", "ghsa_old", "ghsa_new", "ghsa_bad_old", "ghsa_bad_new", "added_dep_malicious", "deprecated_new",
         "marker_strong", "marker_weak", "largestChangedJsSha1", "changedJsSetSha1", "changedJsFileCount", "hook_flags", "hook_changed_sha1"]


def main():
    ap = argparse.ArgumentParser()
    for x in ("run", "trial", "out"): ap.add_argument(f"--{x}", type=Path, required=True)
    a = ap.parse_args(); out = a.out; out.mkdir(parents=True, exist_ok=True)
    at = pd.read_csv(a.run / "attempts.csv", dtype=str, keep_default_na=False); st = json.loads((a.run / "collect_stats.json").read_text())
    assert len(at) == st["stage2_attempts"]
    at["stage2"] = at.stage2.str.replace(r"/tmp/cm_[^/\s]+", "<tmpdir>", regex=True)   # temporary path in one error message
    at.to_csv(out / "attempts_all.csv", index=False, lineterminator="\n")
    kept = at[at.outcome == "kept"].copy(); kept["group"] = kept.tried_group
    assert (kept.feature_group == kept.group).all() and not kept.duplicated("package").any()
    prov = ["pass", "baseline_level", "published_old", "published_new", "integrity_old", "integrity_new", "x1_status"]
    kept[KEY + ["group"] + prov + PJ + OBF + X1 + CHECK].sort_values(["group", "package"]).to_csv(out / "pairs.csv", index=False, lineterminator="\n")
    bad = at[at.outcome.isin(["excluded", "held"])]
    bad[KEY + ["pass", "tried_group", "feature_group", "outcome", "exclude_reasons", "hold_reasons"] + CHECK].to_csv(out / "excluded_held.csv", index=False, lineterminator="\n")
    S = {"stats": st}
    S["kept_by_group"] = kept.group.value_counts().reindex(list("ABCD"), fill_value=0).to_dict()
    S["outcome_by_tried_group"] = at.groupby(["tried_group", "outcome"]).size().unstack(fill_value=0).to_dict(orient="index")
    S["outcome_by_pass"] = at.groupby(["pass", "outcome"]).size().unstack(fill_value=0).to_dict(orient="index")
    reasons = {}
    for col in ("exclude_reasons", "hold_reasons"):
        for v in bad[col]:
            for r in filter(None, v.split(";")): reasons[r] = reasons.get(r, 0) + 1
    S["exclusion_hold_reason_counts"] = dict(sorted(reasons.items()))
    S["excluded_or_held_packages"] = int(bad.package.nunique())
    S["marker_strong_counts"] = pd.Series([m for v in bad.marker_strong for m in filter(None, v.split(";"))]).value_counts().to_dict()
    S["hook_flag_counts"] = pd.Series([m for v in bad.hook_flags for m in filter(None, v.split(";"))]).value_counts().to_dict()
    S["stage2_errors"] = at[at.outcome == "stage2_error"].stage2.str.split(":").str[1].str.strip().value_counts().to_dict()
    # feature validation
    num = lambda s: pd.to_numeric(s.replace({"True": "1", "False": "0", "None": ""}), errors="coerce")
    F = {}
    F["meta_feature_consistent_all_attempts"] = f'{(at[at.stage2 == "ok"].meta_feature_consistent == "True").sum()}/{(at.stage2 == "ok").sum()}'
    F["kept_meta_feature_consistent"] = bool((kept.meta_feature_consistent == "True").all())
    F["x1_status_kept"] = kept.x1_status.value_counts().to_dict()
    F["updateType_values"] = kept.updateType.value_counts().to_dict(); assert set(kept.updateType) <= {"major", "minor", "patch"}
    NUMERIC = [c for c in MODEL_A if c != "updateType"]
    miss = {c: int(num(kept[c]).isna().sum()) for c in NUMERIC}; F["model_A_feature_missing_cells"] = {c: n for c, n in miss.items() if n}
    F["missing_note"] = "obf *Change / *ChangedCode ratios are empty by construction when no JS file exists or changed (same as training data)"
    F["model_A_features"] = len(MODEL_A)
    F["pairs_with_any_missing_non_obf_ratio_feature"] = int(kept[[c for c in NUMERIC if not (c.startswith("obf") and c != "obfChangedFileCount")]].apply(num).isna().any(axis=1).sum())
    g = {}
    for grp, d in kept.groupby("group"):
        iv = num(d.updateInterval) / 86400.0; nd = num(d.newDependencyCount); isa = num(d.installScriptAdded); oc = num(d.obfChangedFileCount)
        c1 = iv >= 90; c2 = (nd == 1) & (isa == 0) & (oc == 0)
        recomputed = pd.Series(["C" if x and y else "A" if x else "B" if y else "D" for x, y in zip(c1, c2)], index=d.index)
        g[grp] = {"n": len(d), "recomputed_group_matches": bool((recomputed == grp).all()), "interval_days_median": round(float(iv.median()), 1),
                  "interval_days_min": round(float(iv.min()), 2), "newDependencyCount_mean": round(float(nd.mean()), 3), "installScriptAdded_sum": int(isa.sum()),
                  "obfChangedFileCount_zero_share": round(float((oc == 0).mean()), 3), "installScriptPresent_share": round(float(num(d.installScriptPresent).mean()), 3),
                  "x1_nonzero_pairs": int((kept.loc[d.index, X1].apply(num).fillna(0) != 0).any(axis=1).sum()),
                  "baseline_level": d.baseline_level.value_counts().to_dict(), "deprecated_new": int((d.deprecated_new == "True").sum()),
                  "published_new_min": d.published_new.min(), "published_new_max": d.published_new.max(),
                  "published_new_year": pd.to_datetime(d.published_new).dt.year.value_counts().sort_index().to_dict()}
        rng = {}
        for c in [c for c in MODEL_A if c != "updateType"]:
            v = num(d[c]).dropna()
            rng[c] = [float(v.min()), float(v.max())] if len(v) else None
        g[grp]["feature_range"] = rng
        neg = [c for c in rng if c not in ("obfHexIdentRatioChange",) and not c.endswith("Change") and rng[c] and rng[c][0] < 0]
        g[grp]["negative_values_in_nonchange_features"] = neg
    F["by_group"] = g; S["feature_validation"] = F
    # normal-check validation on kept pairs (must be clean by construction)
    nc = {"kept_with_mal_or_ossf_hit": int(((kept.osv_mal_old + kept.osv_mal_new + kept.ossf_mal_old + kept.ossf_mal_new) != "").sum()),
          "kept_with_ghsa_malicious": int(((kept.ghsa_bad_old + kept.ghsa_bad_new) != "").sum()), "kept_with_added_dep_malicious": int((kept.added_dep_malicious != "").sum()),
          "kept_with_strong_marker": int((kept.marker_strong != "").sum()), "kept_with_hook_flag": int((kept.hook_flags != "").sum()),
          "kept_with_any_ghsa_record_only": int(((kept.ghsa_old + kept.ghsa_new) != "").sum()), "kept_with_weak_marker_record_only": int((kept.marker_weak != "").sum()),
          "kept_deprecated_record_only": int((kept.deprecated_new == "True").sum()), "kept_with_changed_install_hook_record_only": int((kept.hook_changed_sha1 != "").sum())}
    S["normal_check_validation"] = nc
    # overlap with trial
    tr = pd.read_csv(a.trial, dtype=str, keep_default_na=False); tk = tr[tr.kept == "True"]
    S["trial_overlap"] = {"trial_kept_pairs": len(tk), "same_pair_kept_now": int(kept.merge(tk[KEY], on=KEY).shape[0]),
                          "same_package_kept_now": int(kept.package.isin(set(tk.package)).sum()),
                          "trial_pairs_attempted_now": int(at.merge(tk[KEY], on=KEY).shape[0])}
    S["scope_pairs_max"] = int(kept.package[kept.package.str.startswith("@")].str.split("/").str[0].value_counts().max()) if kept.package.str.startswith("@").any() else 0
    (out / "summary.json").write_text(json.dumps(S, indent=1, default=str) + "\n"); print(json.dumps({k: S[k] for k in ("kept_by_group", "exclusion_hold_reason_counts", "normal_check_validation", "trial_overlap")}, indent=1))


if __name__ == "__main__":
    main()
