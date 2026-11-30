"""Exchangeability check for the validation FPR excess (read-only; no training, no Test).

For each CV cell (seed x fold x model x target), the cell's calibration normals (320 benign + 48 HB) and validation normals
(320 + 48, fold 3: 47 HB) are pooled and re-split many times with the same sizes per class (stratified); the PR #13 rule
(budget k = floor(n*t), threshold = nextafter(s_(k+1)), score >= threshold) is applied to each re-split. Per seed the pooled
validation FPR (sum of 5 cells) is compared with its permutation distribution: one-sided p = P(perm >= observed).
This tests whether calibration and validation normals behave like random splits of the same population for this model.
Usage: python -I -B permutation_test.py --run <seed10 stageA> --out <dir> [--n 2000]
"""
from __future__ import annotations
import argparse, json, math
from pathlib import Path
import numpy as np, pandas as pd


def rule_fp(cal, val, t):
    k = math.floor(len(cal) * t + 1e-12); s = np.sort(cal)[::-1]
    thr = np.nextafter(s[k], np.inf) if k < len(s) else -np.inf
    return int((val >= thr).sum())


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--run", type=Path, required=True); ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--n", type=int, default=2000); a = ap.parse_args(); a.out.mkdir(parents=True, exist_ok=True)
    sc = pd.read_csv(a.run / "scores_dev.csv", float_precision="round_trip"); sc = sc[sc.stage.isin(["calibration", "validation"])]
    dev = pd.read_csv(a.run / "dev_rows.csv", keep_default_na=False)[["row_id", "class"]]
    sc = sc.merge(dev, on="row_id"); sc = sc[sc["class"] != "malicious"]
    rng = np.random.default_rng(20261129)
    res = []
    for (m, sd), gs in sc.groupby(["model", "cal_seed"]):
        for t in (0.01, 0.03, 0.05):
            obs, perm, nval = 0, np.zeros(a.n), 0
            for f, g in gs.groupby("fold"):
                cal, val = g[g.stage == "calibration"], g[g.stage == "validation"]
                obs += rule_fp(cal.score.to_numpy(), val.score.to_numpy(), t); nval += len(val)
                pools = {c: np.concatenate([cal[cal["class"] == c].score.to_numpy(), val[val["class"] == c].score.to_numpy()]) for c in ("benign", "hard_benign")}
                ncal = {c: int((cal["class"] == c).sum()) for c in pools}
                for i in range(a.n):
                    cs, vs = [], []
                    for c, p in pools.items():
                        idx = rng.permutation(len(p)); cs.append(p[idx[:ncal[c]]]); vs.append(p[idx[ncal[c]:]])
                    perm[i] += rule_fp(np.concatenate(cs), np.concatenate(vs), t)
            res.append({"model": m, "cal_seed": sd, "target_fpr": t, "n_val": nval, "observed_fpr": obs / nval, "perm_mean_fpr": float(perm.mean() / nval),
                        "perm_p95_fpr": float(np.quantile(perm, 0.95) / nval), "p_one_sided": float((perm >= obs).mean()),
                        "perm_share_above_target": float((perm / nval > t + 1e-12).mean())})
    R = pd.DataFrame(res); R.to_csv(a.out / "permutation_by_seed.csv", index=False, lineterminator="\n", float_format="%.17g")
    S = {f"{m}|{t}": {"observed_mean": round(float(g.observed_fpr.mean()), 5), "perm_mean": round(float(g.perm_mean_fpr.mean()), 5),
                      "seeds_p_lt_0.05": int((g.p_one_sided < 0.05).sum()), "median_p": round(float(g.p_one_sided.median()), 3),
                      "perm_prob_seed_above_target_mean": round(float(g.perm_share_above_target.mean()), 3)}
         for (m, t), g in R.groupby(["model", "target_fpr"])}
    (a.out / "permutation_summary.json").write_text(json.dumps(S, indent=1) + "\n"); print(json.dumps(S, indent=1))


if __name__ == "__main__":
    main()
