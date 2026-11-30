"""End-to-end check of the DepBee integration branch with real npm packages (no service code is changed here).

For a fixed sample of the frozen normal A-D pairs, runs depbee.service.check_package(name, new_version) with the shipped
final model (real registry metadata and tarballs, depbee's own downloads, baseline selection, depbee-analyzer default
extractors + X1 from the tarball package.json, LightGBMPredictor) and compares with model-training:
  compared_version == the pair's old version, the 27 model features == pairs.csv, score == scores_ad.csv (B, seed 20261109),
  decision == score >= threshold. Package code is never executed (depbee reads tarballs statically).
Usage (in a Python with the integration branch of depbee installed): python -B service_e2e.py --exp <experiments> --per-group 10 --out <json>
"""
from __future__ import annotations
import argparse, json, math, time
from pathlib import Path
import pandas as pd

KEY = ["package", "old_version", "new_version"]


def same(a, b):
    if a is None or b is None: return a is None and b is None
    if isinstance(a, float) or isinstance(b, float): return float(a) == float(b) or (math.isnan(float(a)) and math.isnan(float(b)))
    return a == b


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--exp", type=Path, required=True); ap.add_argument("--per-group", type=int, default=10)
    ap.add_argument("--out", type=Path, required=True); a = ap.parse_args()
    from depbee import bundled
    from depbee.service import check_package
    model_dir = bundled.DIRS["model_dir"]
    man = json.loads((model_dir / "manifest.json").read_text())
    P = pd.read_csv(a.exp / "d08_normal_collection_main/results/pairs.csv", dtype=str, keep_default_na=False)
    S = pd.read_csv(a.exp / "d08_normal_ad_eval/results/scores_ad.csv", float_precision="round_trip", dtype={"old_version": str, "new_version": str})
    S = S[(S.model == "B") & (S.cal_seed == 20261109)]; P = P.merge(S[KEY + ["score"]], on=KEY)
    sample = pd.concat([P[P.group == g].sample(a.per_group, random_state=20261130) for g in "ABCD"])
    rows = []
    for r in sample.itertuples(index=False):
        t = time.time()
        rec = {"package": r.package, "old_version": r.old_version, "new_version": r.new_version, "group": r.group}
        try:
            rep = check_package(r.package, r.new_version, model_dir=model_dir, no_cache=True)
            it = rep["results"][0]
            f = it.get("features") or {}
            mism = []
            for n in man["feature_names"]:
                exp = getattr(r, n); got = f.get(n, "MISSING")
                e = None if exp in ("", "None") else exp if n == "updateType" else {"True": True, "False": False}.get(exp, None) if n in man["boolean_features"] else float(exp)
                if got == "MISSING" or not same(got if not isinstance(got, bool) or n in man["boolean_features"] else got, e): mism.append(n)
            rec.update({"status": it["status"], "reason": it.get("reason"), "compared_version": it.get("compared_version"),
                        "baseline_same": it.get("compared_version") == r.old_version, "feature_mismatch": ";".join(mism),
                        "score": it.get("score"), "training_score": r.score, "score_equal": it.get("score") == r.score,
                        "decision_equal": (it.get("score") is not None) and ((it["score"] >= man["threshold"]) == (r.score >= man["threshold"])),
                        "flagged": it["status"] == "flagged", "x1_warning": any("X1" in e for e in it.get("evidence", [])),
                        "rules_status": (it.get("rules") or {}).get("status"), "known_malicious": (it.get("known_malicious") or {}).get("status"),
                        "seconds": round(time.time() - t, 2)})
        except Exception as exc:  # noqa: BLE001
            rec.update({"status": f"error: {type(exc).__name__}: {str(exc)[:160]}"})
        rows.append(rec)
    D = pd.DataFrame(rows)
    ok = D[D.status.isin(["flagged", "not_flagged"])]
    s = {"pairs": len(D), "scored": len(ok), "status_counts": D.status.value_counts().to_dict(),
         "baseline_same": int(ok.baseline_same.sum()), "features_equal": int((ok.feature_mismatch == "").sum()),
         "scores_equal_bitwise": int(ok.score_equal.sum()), "decisions_equal": int(ok.decision_equal.sum()),
         "flagged_by_group": ok[ok.flagged].group.value_counts().to_dict(), "x1_warnings": int(ok.x1_warning.sum()),
         "model_id": man["model_id"], "threshold": man["threshold"], "median_seconds": float(D.seconds.median()) if "seconds" in D else None}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    D.to_csv(a.out.with_suffix(".csv"), index=False, lineterminator="\n", float_format="%.17g")
    a.out.write_text(json.dumps(s, indent=1) + "\n"); print(json.dumps(s, indent=1))


if __name__ == "__main__":
    main()
