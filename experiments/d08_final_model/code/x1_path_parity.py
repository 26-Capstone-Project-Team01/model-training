"""X1 (code_context) extraction path check: training path vs the DepBee service path, on the frozen normal A-D pairs.

Training (extract_x1.py): snapshot package_json = the tarball's package.json, source = the unpacked tarball.
Service (depbee _RegistrySource -> depbee_analyzer build_snapshot): package_json = the packument manifest, source = the unpacked tarball.
Both use depbee-analyzer d56738c CodeContextExtractor. Static only (tarballs verified, unpacked with filter="data", read, deleted).
Also compares the package_json + obfuscation features of the model computed from both package.json sources.
Usage: python -I -B x1_path_parity.py --analyzer-src <d56738c src> --pairs <frozen pairs.csv> --out <dir>
"""
from __future__ import annotations
import argparse, base64, hashlib, io, json, sys, tarfile, tempfile
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd, requests

X1 = ["installHookNewProgramCount", "installHookArgsChanged", "installHookRefFileChanged", "installHookNewExternalExecCount", "addedProcExecCallCount", "addedNetworkCallCount"]
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def tarball(man):
    d = man["dist"]; data = requests.get(d["tarball"], timeout=120).content
    s = [t for t in (d.get("integrity") or "").split() if t.startswith("sha512-")]
    assert (hashlib.sha512(data).digest() in {base64.b64decode(t[7:]) for t in s}) if s else hashlib.sha1(data).hexdigest() == d["shasum"]
    return data


def main():
    ap = argparse.ArgumentParser()
    for k in ("analyzer-src", "pairs", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    a = ap.parse_args(); sys.path.insert(0, str(a.analyzer_src)); a.out.mkdir(parents=True, exist_ok=False)
    from depbee_analyzer.core import loader
    from depbee_analyzer.core.models import PackageVersionSnapshot as Snap
    from depbee_analyzer.extractors.code_context import CodeContextExtractor
    from depbee_analyzer.extractors.package_json import PackageJsonExtractor
    P = pd.read_csv(a.pairs, dtype=str, keep_default_na=False); rows = []
    for r in P.itertuples(index=False):
        rec = {"package": r.package, "old_version": r.old_version, "new_version": r.new_version, "group": r.group}
        try:
            doc = requests.get(f"https://registry.npmjs.org/{r.package.replace('/', '%2F')}", timeout=60).json()
            with tempfile.TemporaryDirectory(prefix="x1p_") as tmp:
                roots, tj = {}, {}
                for side, v in (("old", r.old_version), ("new", r.new_version)):
                    t = Path(tmp) / side; t.mkdir()
                    with tarfile.open(fileobj=io.BytesIO(tarball(doc["versions"][v])), mode="r:gz") as tar: tar.extractall(t, filter="data")
                    roots[side] = loader._locate_package_root(t, r.package, v); tj[side] = json.loads((roots[side] / "package.json").read_text(encoding="utf-8"))
                vs = {"old": r.old_version, "new": r.new_version}
                tr = CodeContextExtractor().extract(*(Snap(r.package, vs[s], EPOCH, tj[s], roots[s]) for s in ("old", "new")))
                sv = CodeContextExtractor().extract(*(Snap(r.package, vs[s], EPOCH, doc["versions"][vs[s]], roots[s]) for s in ("old", "new")))
                pj_t = PackageJsonExtractor().extract(*(Snap(r.package, vs[s], loader.get_publish_time(doc, r.package, vs[s]), tj[s], None) for s in ("old", "new")))
                pj_m = PackageJsonExtractor().extract(*(Snap(r.package, vs[s], loader.get_publish_time(doc, r.package, vs[s]), doc["versions"][vs[s]], None) for s in ("old", "new")))
            rec.update({"status": "ok", **{f"{k}_train": tr[k] for k in X1}, **{f"{k}_service": sv[k] for k in X1},
                        "x1_equal": all(tr[k] == sv[k] for k in X1), "x1_diff": ";".join(k for k in X1 if tr[k] != sv[k]),
                        "scripts_equal": all((tj[s].get("scripts") or {}) == (doc["versions"][vs[s]].get("scripts") or {}) for s in vs),
                        "pj_tarball_vs_manifest_diff": ";".join(k for k in pj_t if pj_t[k] != pj_m[k]),
                        "stored_x1_equal_train_path": all(str(tr[k]) == getattr(r, k) for k in X1)})
        except Exception as exc:  # noqa: BLE001
            rec.update({"status": f"error: {type(exc).__name__}"})
        rows.append(rec)
    D = pd.DataFrame(rows); D.to_csv(a.out / "x1_path_parity.csv", index=False, lineterminator="\n")
    ok = D[D.status == "ok"]
    s = {"pairs": len(D), "ok": len(ok), "x1_equal": int(ok.x1_equal.sum()), "x1_diff_features": ok.x1_diff[ok.x1_diff != ""].str.split(";").explode().value_counts().to_dict(),
         "scripts_equal": int(ok.scripts_equal.sum()), "pj_diff_pairs": int((ok.pj_tarball_vs_manifest_diff != "").sum()),
         "pj_diff_features": ok.pj_tarball_vs_manifest_diff[ok.pj_tarball_vs_manifest_diff != ""].str.split(";").explode().value_counts().to_dict(),
         "stored_x1_reproduced": int(ok.stored_x1_equal_train_path.sum()), "x1_diff_by_group": ok[~ok.x1_equal].group.value_counts().to_dict()}
    (a.out / "summary.json").write_text(json.dumps(s, indent=1) + "\n"); print(json.dumps(s, indent=1))


if __name__ == "__main__":
    main()
