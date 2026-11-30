"""Small trial collection of evaluation-only normal pairs for groups A-D (experiments/d08_plans/DATA_COLLECTION_PLAN.md).

Static only: package code and install scripts are never executed; nothing is installed from the candidate packages.
No model is loaded and no score is computed here.
Reuses the data repository's code (npm-malware-package-pairs, imported by path, unmodified):
  derived/package_json_features/sample_benign_pairs.py  SEARCH_QUERIES (popular-package candidate pool)
  derived/pairs/baseline_rule.py                        fetch_slice (packument slice), OsvMalIndex (OSV dump MAL-*), select_baseline (rule)
and depbee-analyzer's PackageJsonExtractor + ObfuscationExtractor for the stage-2 features.
Groups (mutually exclusive): cond1 = updateInterval >= 90 days; cond2 = newDependencyCount == 1 and installScriptAdded == 0
and obfChangedFileCount == 0. A = cond1 only, B = cond2 only, C = both, D = neither.
Stage 1 (metadata only): for each candidate package, every stable version with a baseline (select_baseline, OSV-excluded) gets
  interval / newDependencyCount / installScriptAdded from the packument slice (same definitions as PackageJsonExtractor);
  the metadata group uses cond2 without the JS term. One pair per package, assigned to the rarest still-needed group (C, B, A, D),
  most recent version within that group (B/C: up to 3 most recent candidate versions are tried in stage 2).
Stage 2 (tarball, only for picked pairs): old/new tarballs downloaded, dist.integrity (sha512) or shasum verified, extracted with
  tarfile filter="data" into a temp dir, features extracted statically; the final group uses the extracted features.
Normal-status checks: OSV MAL-* (dump) for old and new; npm deprecation message recorded. GitHub Advisory API is not reachable
  from this environment (not checked). Packages already in the data repository (any class, any split, excluded) are skipped.
Usage: python -I -B collect_trial.py --data <npm-malware-package-pairs> --analyzer <depbee-analyzer checkout> --osv <all.zip> --out <dir>
       [--per-group 15] [--max-packages 600] [--seed 20261130]
"""
from __future__ import annotations
import argparse, base64, csv, hashlib, importlib.util, io, json, random, sys, tarfile, tempfile, time
from datetime import datetime
from pathlib import Path
import requests

GROUPS = ("C", "B", "A", "D")          # rarest first
DAYS = 86400.0


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


class Meter:
    def __init__(self): self.calls = 0; self.bytes = 0; self.seconds = 0.0
    def get(self, url, **kw):
        t = time.time(); r = requests.get(url, **kw); self.seconds += time.time() - t; self.calls += 1; self.bytes += len(r.content); return r


def group_of(c1: bool, c2: bool) -> str: return "C" if c1 and c2 else "A" if c1 else "B" if c2 else "D"


def excluded_packages(data: Path) -> set[str]:
    ex = set()
    for row in csv.DictReader(open(data / "derived/pairs/baselines.csv", encoding="utf-8")): ex.add(row["package"])
    for p in data.glob("pairs/**/meta.json"):
        try: ex.add(json.loads(p.read_text(encoding="utf-8")).get("package") or "")
        except (OSError, ValueError): pass
    for p in data.glob("derived/**/*pairs*.csv"):
        try:
            for row in csv.DictReader(open(p, encoding="utf-8")):
                if row.get("package"): ex.add(row["package"])
        except (OSError, csv.Error, UnicodeDecodeError): pass
    ex.discard(""); return ex


def verified_tarball(meter: Meter, manifest: dict) -> bytes:
    dist = manifest.get("dist") or {}; r = meter.get(dist["tarball"], timeout=60); r.raise_for_status(); data = r.content
    integ = dist.get("integrity", "")
    if integ.startswith("sha512-"):
        assert base64.b64encode(hashlib.sha512(data).digest()).decode() == integ[7:], "sha512 mismatch"
    elif dist.get("shasum"):
        assert hashlib.sha1(data).hexdigest() == dist["shasum"], "sha1 mismatch"
    else:
        raise AssertionError("no integrity information")
    return data


def unpack(data: bytes, target: Path) -> Path:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(target, filter="data")
    roots = [p for p in target.iterdir() if p.is_dir()]
    return roots[0] if len(roots) == 1 else target


def main():
    ap = argparse.ArgumentParser()
    for k in ("data", "analyzer", "osv", "out"): ap.add_argument(f"--{k}", type=Path, required=True)
    ap.add_argument("--per-group", type=int, default=15); ap.add_argument("--max-packages", type=int, default=600); ap.add_argument("--seed", type=int, default=20261130)
    a = ap.parse_args(); out = a.out; out.mkdir(parents=True, exist_ok=True); cache = out / "packument_cache"
    BR = load(a.data / "derived/pairs/baseline_rule.py", "baseline_rule")
    SB = load(a.data / "derived/package_json_features/sample_benign_pairs.py", "sample_benign_pairs")
    sys.path.insert(0, str(a.analyzer / "src"))
    from depbee_analyzer.extractors.package_json import PackageJsonExtractor
    from depbee_analyzer.extractors.obfuscation import ObfuscationExtractor
    from depbee_analyzer.core.models import PackageVersionSnapshot
    meter = Meter(); BR.requests = type("R", (), {"get": staticmethod(meter.get), "RequestException": requests.RequestException})
    t0 = time.time(); osv = BR.OsvMalIndex.from_zip(a.osv); t_osv = time.time() - t0
    excluded = excluded_packages(a.data)
    # candidate pool (same queries as the existing benign sampler)
    pool = {}
    for q in SB.SEARCH_QUERIES:
        r = meter.get(f"{BR.REGISTRY}/-/v1/search", params={"text": q, "size": 250, "popularity": 1.0}, timeout=30)
        if r.ok:
            for o in r.json().get("objects", []):
                n = (o.get("package") or {}).get("name")
                if n and n not in excluded: pool.setdefault(n, None)
    names = sorted(pool); random.Random(a.seed).shuffle(names)
    scope_count, picked, log = {}, {g: [] for g in GROUPS}, []
    stats = {"pool": len(names), "excluded_known_packages": len(excluded), "packages_examined": 0, "packument_failed": 0, "stage1_candidates_by_group": {g: 0 for g in GROUPS},
             "packages_with_any_candidate": 0, "stage2_attempted": 0, "stage2_failed": 0, "stage2_group_changed": 0, "osv_mal_hits": 0}
    for pkg in names:
        if all(len(picked[g]) >= a.per_group for g in GROUPS) or stats["packages_examined"] >= a.max_packages: break
        scope = pkg.split("/")[0] if pkg.startswith("@") else None
        if scope and scope_count.get(scope, 0) >= 3: continue
        stats["packages_examined"] += 1
        sl = BR.fetch_slice(pkg, cache)
        if not sl: stats["packument_failed"] += 1; continue
        mal = lambda v, p=pkg: bool(osv.malicious_ids(p, v))
        cands = {g: [] for g in GROUPS}
        for v, t in sl["time"].items():
            pv = BR.parse(v)
            if pv is None or pv.prerelease or BR.is_snapshot(pv) or v not in sl["versions"] or mal(v): continue
            b = BR.select_baseline(sl, v, is_malicious_version=mal)
            if not b.version: continue
            old, new = sl["versions"][b.version], sl["versions"][v]
            days = (BR._ts(sl["time"][v]) - BR._ts(sl["time"][b.version])).total_seconds() / DAYS
            ndc = len(set(new["deps"]) - set(old["deps"])); isa = bool(set(new["hooks"]) - set(old["hooks"]))
            g = group_of(days >= 90, ndc == 1 and not isa)
            cands[g].append((BR._ts(t), v, b.version, b.level, days, ndc, isa))
        for g in GROUPS: stats["stage1_candidates_by_group"][g] += len(cands[g])
        if any(cands.values()): stats["packages_with_any_candidate"] += 1
        need = [g for g in GROUPS if cands[g] and len(picked[g]) < a.per_group]
        if not need: continue
        def stage2(pkg, g, new_v, old_v, level, days, ndc, isa):
            """Returns True when the pair was kept."""
            t_pair, b_pair = time.time(), meter.bytes
            stats["stage2_attempted"] += 1; rec = {"package": pkg, "old_version": old_v, "new_version": new_v, "baseline_level": level, "meta_group": g,
                                                     "interval_days": round(days, 3), "meta_newDependencyCount": ndc, "meta_installScriptAdded": isa}
            try:
                r = meter.get(f"{BR.REGISTRY}/{pkg.replace('/', '%2F')}", timeout=60); r.raise_for_status(); doc = r.json()
                with tempfile.TemporaryDirectory() as tmp:
                    snaps = {}
                    for side, ver in (("old", old_v), ("new", new_v)):
                        man = doc["versions"][ver]; root = unpack(verified_tarball(meter, man), Path(tmp) / side)
                        snaps[side] = PackageVersionSnapshot(package=pkg, version=ver, published_at=datetime.fromisoformat(doc["time"][ver].replace("Z", "+00:00")),
                                                             package_json=man, source_dir=root)
                    feats = {**PackageJsonExtractor().extract(snaps["old"], snaps["new"]), **ObfuscationExtractor().extract(snaps["old"], snaps["new"])}
                fg = group_of(feats["updateInterval"] / DAYS >= 90, feats["newDependencyCount"] == 1 and not feats["installScriptAdded"] and feats["obfChangedFileCount"] == 0)
                rec.update({"feature_group": fg, "updateInterval_days": round(feats["updateInterval"] / DAYS, 3), "newDependencyCount": feats["newDependencyCount"],
                            "installScriptAdded": feats["installScriptAdded"], "obfChangedFileCount": feats["obfChangedFileCount"],
                            "osv_mal_old": ";".join(osv.malicious_ids(pkg, old_v)), "osv_mal_new": ";".join(osv.malicious_ids(pkg, new_v)),
                            "deprecated_new": bool(doc["versions"][new_v].get("deprecated")), "stage2": "ok"})
                if rec["osv_mal_old"] or rec["osv_mal_new"]: stats["osv_mal_hits"] += 1
                if fg != g: stats["stage2_group_changed"] += 1
                if len(picked[fg]) < a.per_group and not (rec["osv_mal_old"] or rec["osv_mal_new"]):
                    picked[fg].append(rec); rec["kept"] = True
                    if scope: scope_count[scope] = scope_count.get(scope, 0) + 1
                else: rec["kept"] = False
            except Exception as exc:  # noqa: BLE001 (record and continue; never executes package code)
                stats["stage2_failed"] += 1; rec.update({"stage2": f"error: {type(exc).__name__}", "kept": False})
            log.append(rec)
            rec["stage2_seconds"] = round(time.time() - t_pair, 2); rec["stage2_bytes"] = meter.bytes - b_pair
            return bool(rec.get("kept"))
        g = need[0]
        tries = sorted(cands[g], reverse=True)[: (3 if g in ("B", "C") else 1)]   # B/C: up to 3 most recent versions
        for _, new_v, old_v, level, days, ndc, isa in tries:
            ok = stage2(pkg, g, new_v, old_v, level, days, ndc, isa)
            if ok: break
    stats.update({"picked_by_group": {g: len(v) for g, v in picked.items()}, "http_calls": meter.calls, "http_bytes": meter.bytes, "http_seconds": round(meter.seconds, 1),
                  "osv_index_seconds": round(t_osv, 1), "wall_seconds": round(time.time() - t0, 1), "seed": a.seed, "per_group_target": a.per_group,
                  "collected_at_utc": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "stage2_confirmation_by_meta_group": {g: {"attempted": sum(1 for r in log if r["meta_group"] == g), "same_group": sum(1 for r in log if r["meta_group"] == g and r.get("feature_group") == g)} for g in GROUPS}})
    cols = ["package", "old_version", "new_version", "baseline_level", "meta_group", "feature_group", "kept", "interval_days", "updateInterval_days", "meta_newDependencyCount",
            "newDependencyCount", "meta_installScriptAdded", "installScriptAdded", "obfChangedFileCount", "osv_mal_old", "osv_mal_new", "deprecated_new", "stage2", "stage2_seconds", "stage2_bytes"]
    with open(out / "trial_pairs.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore", lineterminator="\n"); w.writeheader(); w.writerows(log)
    (out / "trial_stats.json").write_text(json.dumps(stats, indent=1) + "\n"); print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
