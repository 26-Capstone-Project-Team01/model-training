"""Main collection of evaluation-only normal pairs for groups A-D (pre-registered: ../PLAN.md).

Static only: package code and install scripts are never executed, nothing from a candidate package is installed, and no model is
loaded or scored. Tarballs are verified (sha512 integrity or sha1 shasum), unpacked with tarfile filter="data" into a temporary
directory, read as text, and deleted; they are never stored.

Subcommands
  pool      build and freeze the candidate pool (npm search, fixed queries, known-package exclusion)  -> pool.csv, pool_meta.json
  selftest  unit checks for the group rule, OSV range matching, marker and hook checks
  parity    re-extract a fixed sample of D08 Train benign/hard-benign registry pairs and compare with the stored training features
  collect   Pass 1 (B, C) and Pass 2 (A, D) over the frozen pool, normal-status checks, features   -> pairs/excluded/attempts/stats

Feature extraction reproduces the training paths (see PLAN.md 6):
  package_json + obfuscation: snapshot with package_json = packument manifest, published_at = packument time (RegistrySnapshotSource /
    build_snapshot as in feature-extractor 391e546 batch-manifest for registry rows; both extractors are byte-identical in d56738c
    after the module rename), source_dir = loader._locate_package_root(extracted tarball).
  X1 (code_context, d56738c): snapshot with package_json = the tarball's package.json, published_at = 1970-01-01 (as extract_x1.py).
Usage: python -I -B collect_main.py <subcommand> --cfg <config.json> [--out DIR]
"""
from __future__ import annotations
import argparse, base64, csv, hashlib, importlib.util, io, json, math, random, re, sys, tarfile, tempfile, threading, time, zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import requests

DAYS = 86400.0
GROUPS = ("A", "B", "C", "D")
KEY = ("package", "old_version", "new_version")
X1 = ["installHookNewProgramCount", "installHookArgsChanged", "installHookRefFileChanged", "installHookNewExternalExecCount", "addedProcExecCallCount",
      "addedNetworkCallCount"]
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

# ---- static marker checks (PLAN.md 5) -------------------------------------------------------------------------------------
# Hidden-loader family markers, verbatim from experiments/d08_g2g_recovery/code/scan_hidden_raw.py (strong: pair is held)
STRONG = {
    "version_tag": re.compile(r"global\[['\"][^'\"]{1,4}['\"]\]\s*=\s*['\"]\d+-[^'\"]{0,40}['\"]"),
    "version_tag_globalThis": re.compile(r"globalThis\.\w{1,4}\s*=\s*['\"][A-Z]?\d+-[^'\"]{0,40}['\"]"),
    "global_V": re.compile(r"global\[['\"]_V['\"]\]"),
    "global_r_require": re.compile(r"global\[['\"]r['\"]\]\s*=\s*require"),
    "dollar_underscore_array": re.compile(r"var\s+_\$_[0-9a-f]{4}\s*=\s*\(function"),
}
HIDDEN_AFTER_BLANKS = re.compile(r"[ \t]{100,}[^\s]")          # code after >= 100 blanks on one line (scan_pairs.BLANKS + code)
# common in legitimate code: recorded only
WEAK = {"eval_like": re.compile(r"\beval\b|new Function|Function\("), "from_char_code": re.compile(r"fromCharCode"),
        "string_array_rotation": re.compile(r"\.push\(\s*\w+\.shift\(\)\s*\)")}
# install hook command (new or changed hooks of the new version): network fetch / inline code / shell pipe -> pair is held
HOOK_FLAGS = {"url": re.compile(r"https?://|\bftp://", re.I), "download_tool": re.compile(r"\b(curl|wget|Invoke-WebRequest|iwr|bitsadmin|certutil)\b", re.I),
              "inline_node": re.compile(r"\bnode\s+(-e|--eval|-p|--print)\b"), "pipe_shell": re.compile(r"\|\s*(ba|z)?sh\b|\|\s*bash\b|\bsh\s+-c\b"),
              "encoded": re.compile(r"base64|\\x[0-9a-f]{2}|atob\(", re.I), "powershell": re.compile(r"powershell|pwsh", re.I)}
DEPRECATION_BAD = re.compile(r"malicious|malware|compromis|hijack|backdoor|account takeover|unauthori[sz]ed publish|do not (use|install) this version", re.I)
GHSA_BAD = re.compile(r"malicious (package|code|version|release)|\bmalware\b|compromised|backdoor|embedded malicious", re.I)   # summary line only
SCAN_CAP = 2_000_000                                             # characters per file scanned for markers


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def sha1(s: str) -> str: return hashlib.sha1(s.encode("utf-8", "surrogatepass")).hexdigest()


def sha256f(p) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""): h.update(b)
    return h.hexdigest()


def group_of(c1: bool, c2: bool) -> str: return "C" if c1 and c2 else "A" if c1 else "B" if c2 else "D"


def rng_for(seed: int, *parts) -> random.Random: return random.Random(":".join(map(str, (seed, *parts))))


class Meter:
    def __init__(self): self.calls = 0; self.bytes = 0; self.seconds = 0.0; self.lock = threading.Lock()
    def get(self, url, **kw):
        t = time.time(); r = requests.get(url, **kw)
        with self.lock: self.seconds += time.time() - t; self.calls += 1; self.bytes += len(r.content)
        return r


# ---- advisory indexes -----------------------------------------------------------------------------------------------------
class AdvisoryIndex:
    """OSV-format entries by npm package name. Version matching = baseline_rule.OsvMalIndex (versions list first, SEMVER ranges
    only when there is no versions list) for MAL; for GHSA the versions list OR the ranges (any hit)."""
    def __init__(self, BR): self.BR = BR; self.e: dict[str, list[dict]] = {}

    def add(self, doc: dict, source: str):
        for aff in doc.get("affected", []):
            p = aff.get("package", {})
            if p.get("ecosystem") != "npm": continue
            ranges = [[(k, v) for ev in r.get("events", []) for k, v in ev.items()] for r in aff.get("ranges", []) if r.get("type") in ("SEMVER", "ECOSYSTEM")]
            text = doc.get("summary", "") or ""
            cwes = {c for c in (doc.get("database_specific", {}) or {}).get("cwe_ids", []) or []}
            self.e.setdefault(p["name"], []).append({"id": doc["id"], "source": source, "versions": aff.get("versions", []) or [], "ranges": ranges,
                                                     "bad": bool(GHSA_BAD.search(text)) or "CWE-506" in cwes})

    def hits(self, package: str, version: str, mal_rule: bool) -> list[dict]:
        out, pv = [], self.BR.parse(version)
        for en in self.e.get(package, []):
            if mal_rule and en["versions"]: hit = version in en["versions"]
            else: hit = version in en["versions"] or (pv is not None and any(self.BR._in_range(pv, r) for r in en["ranges"]))
            if hit: out.append(en)
        return out

    def has_package(self, package: str) -> bool: return package in self.e

    def whole_package(self, package: str) -> bool:
        """an entry that marks every version (no versions list, range introduced 0 without fixed)"""
        return any(not en["versions"] and any(r and r[0] == ("introduced", "0") and not any(k in ("fixed", "last_affected") for k, _ in r) for r in en["ranges"])
                   for en in self.e.get(package, []))


def build_indexes(cfg, BR):
    ref = Path(cfg["refdata"]); t = time.time()
    osv_mal, osv_ghsa = AdvisoryIndex(BR), AdvisoryIndex(BR)
    with zipfile.ZipFile(ref / "osv_npm_all.zip") as z:
        for n in z.namelist():
            if n.startswith("MAL-"): osv_mal.add(json.loads(z.read(n)), "osv_dump")
            elif n.startswith("GHSA-"): osv_ghsa.add(json.loads(z.read(n)), "osv_dump")
    ossf = AdvisoryIndex(BR)
    for p in (p for p in (ref / "ossf-malicious-packages/osv/malicious/npm").rglob("*.json") if p.is_file()): ossf.add(json.loads(p.read_text(encoding="utf-8")), "ossf")
    ghsa = AdvisoryIndex(BR)
    for p in (p for p in (ref / "github-advisory-database/advisories/github-reviewed").rglob("*.json") if p.is_file()):
        d = json.loads(p.read_text(encoding="utf-8"))
        if not d.get("withdrawn"): ghsa.add(d, "ghsa_repo")
    return {"osv_mal": osv_mal, "osv_ghsa": osv_ghsa, "ossf": ossf, "ghsa": ghsa, "seconds": round(time.time() - t, 1)}


# ---- data repository references -------------------------------------------------------------------------------------------
def excluded_packages(data: Path) -> set[str]:
    """every package of the data repository (any class, split, holdout or excluded), as the trial collector."""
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


def malicious_refs(data: Path):
    """D08 malicious_pair_groups: payload SHA-1 sets and added dependency names."""
    largest, sets, deps = set(), set(), set()
    for r in csv.DictReader(open(data / "derived/pairs/malicious_pair_groups.csv", encoding="utf-8")):
        if r["largestChangedJsSha1"]: largest.add(r["largestChangedJsSha1"])
        if r["changedJsSetSha1"]: sets.add(r["changedJsSetSha1"])
        deps |= {d for d in re.split(r"[;|, ]+", r.get("addedDependencies", "")) if d}
    return largest, sets, deps


# ---- analyzer --------------------------------------------------------------------------------------------------------------
class Analyzer:
    def __init__(self, src: Path):
        sys.path.insert(0, str(src))
        from depbee_analyzer.core import loader
        from depbee_analyzer.core.models import PackageVersionSnapshot
        from depbee_analyzer.extractors.package_json import PackageJsonExtractor
        from depbee_analyzer.extractors.obfuscation import ObfuscationExtractor, changed_files, collect_source_files
        from depbee_analyzer.extractors.code_context import CodeContextExtractor, FEATURE_NAMES
        assert list(FEATURE_NAMES) == X1, FEATURE_NAMES
        self.loader, self.Snap, self.PJ, self.OBF, self.CC, self.changed_files, self.collect = loader, PackageVersionSnapshot, PackageJsonExtractor, ObfuscationExtractor, CodeContextExtractor, changed_files, collect_source_files


def verified_tarball(meter, man) -> tuple[bytes, str]:
    dist = man.get("dist") or {}; r = meter.get(dist["tarball"], timeout=120); r.raise_for_status(); data = r.content
    sha512 = [t for t in (dist.get("integrity") or "").split() if t.startswith("sha512-")]
    if sha512:
        if hashlib.sha512(data).digest() not in {base64.b64decode(t[7:]) for t in sha512}: raise ValueError("integrity: sha512 mismatch")
        return data, "sha512"
    if dist.get("shasum"):
        if hashlib.sha1(data).hexdigest() != dist["shasum"]: raise ValueError("integrity: sha1 mismatch")
        return data, "sha1"
    raise ValueError("integrity: none")


def extract_pair(A: Analyzer, meter, doc: dict, pkg: str, old_v: str, new_v: str, work: Path) -> dict:
    """features (package_json 7 + obfuscation 22 + X1 6) and the static check inputs. Never executes package code."""
    roots, checks = {}, {}
    for side, ver in (("old", old_v), ("new", new_v)):
        data, m = verified_tarball(meter, doc["versions"][ver]); checks[side] = m
        tgt = work / side; tgt.mkdir()
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar: tar.extractall(tgt, filter="data")
        roots[side] = A.loader._locate_package_root(tgt, pkg, ver)
    meta = {s: A.Snap(package=pkg, version=v, published_at=A.loader.get_publish_time(doc, pkg, v), package_json=doc["versions"][v], source_dir=roots[s])
            for s, v in (("old", old_v), ("new", new_v))}
    f = {**A.PJ().extract(meta["old"], meta["new"]), **A.OBF().extract(meta["old"], meta["new"])}
    try:
        tj = {s: json.loads((roots[s] / "package.json").read_text(encoding="utf-8")) for s in roots}
        assert all(isinstance(v, dict) for v in tj.values())
        tsnap = {s: A.Snap(package=pkg, version=v, published_at=EPOCH, package_json=tj[s], source_dir=roots[s]) for s, v in (("old", old_v), ("new", new_v))}
        x1 = A.CC().extract(tsnap["old"], tsnap["new"]); f.update({k: x1[k] for k in X1}); f["x1_status"] = "ok"
    except Exception as exc:  # noqa: BLE001  (X1-only failure: level L2 in X1_PARITY_TEST_PLAN; recorded, features left empty)
        f.update({k: None for k in X1}); f["x1_status"] = f"error: {type(exc).__name__}"
    changed = sorted(A.changed_files(A.collect(meta["old"]), A.collect(meta["new"])), key=lambda c: c.relative_path)
    f["_changed"] = [(c.relative_path, c.text, c.size_bytes) for c in changed]; f["_integrity"] = checks
    return f


# ---- static normal-status checks -------------------------------------------------------------------------------------------
def marker_scan(changed) -> dict:
    strong, weak = set(), set()
    for _, text, _ in changed:
        t = text[:SCAN_CAP]
        strong |= {k for k, rx in STRONG.items() if rx.search(t)}
        if HIDDEN_AFTER_BLANKS.search(t): strong.add("code_after_100_blanks")
        weak |= {k for k, rx in WEAK.items() if rx.search(t)}
    return {"strong": sorted(strong), "weak": sorted(weak)}


def hook_flags(old_man: dict, new_man: dict, BR) -> tuple[list[str], list[str]]:
    """flags on install hooks that are new or changed in the new version; returns (flags, sha1 of each such hook entry)."""
    o, n = (m.get("scripts") or {} for m in (old_man, new_man)); flags, hashes = set(), []
    for k in BR.INSTALL_HOOKS:
        v = n.get(k)
        if isinstance(v, str) and o.get(k) != v:
            hashes.append(sha1(f"{k}={v}")[:16]); flags |= {f for f, rx in HOOK_FLAGS.items() if rx.search(v)}
    return sorted(flags), hashes


def normal_checks(ctx, pkg, old_v, new_v, doc, feats, added_deps) -> tuple[list[str], list[str], dict]:
    """returns (exclude reasons, hold reasons, record). exclude = evidence of malicious/compromised; hold = unresolved static marker."""
    ix, BR = ctx["ix"], ctx["BR"]; ex, hold, rec = [], [], {}
    for side, v in (("old", old_v), ("new", new_v)):
        rec[f"osv_mal_{side}"] = ";".join(e["id"] for e in ix["osv_mal"].hits(pkg, v, True))
        rec[f"ossf_mal_{side}"] = ";".join(e["id"] for e in ix["ossf"].hits(pkg, v, True))
        g = ix["ghsa"].hits(pkg, v, False) + ix["osv_ghsa"].hits(pkg, v, False)
        rec[f"ghsa_{side}"] = ";".join(sorted({e["id"] for e in g})); rec[f"ghsa_bad_{side}"] = ";".join(sorted({e["id"] for e in g if e["bad"]}))
        if rec[f"osv_mal_{side}"] or rec[f"ossf_mal_{side}"]: ex.append(f"mal_advisory_{side}")
        if rec[f"ghsa_bad_{side}"]: ex.append(f"ghsa_malicious_{side}")
    if not ex and (ix["osv_mal"].has_package(pkg) or ix["ossf"].has_package(pkg)): ex.append("package_has_mal_history")
    if any(e["bad"] for e in ix["ghsa"].e.get(pkg, []) + ix["osv_ghsa"].e.get(pkg, [])) and not any(r.startswith("ghsa_malicious") for r in ex):
        ex.append("package_has_ghsa_malicious_history")
    bad_deps = sorted(d for d in added_deps if ix["osv_mal"].whole_package(d) or ix["ossf"].whole_package(d) or d in ctx["mal_deps"])
    rec["added_dep_malicious"] = ";".join(sha1(d)[:16] for d in bad_deps)
    if bad_deps: ex.append("added_dependency_malicious")
    dep = doc["versions"][new_v].get("deprecated"); rec["deprecated_new"] = bool(dep)
    if isinstance(dep, str) and DEPRECATION_BAD.search(dep): ex.append("deprecated_security_message")
    if any(re.fullmatch(r"\d+\.\d+\.\d+-security(\.\d+)?", v) for v in doc.get("versions", {})): ex.append("npm_security_placeholder")
    if (doc.get("time") or {}).get("unpublished"): ex.append("package_unpublished")
    changed = feats["_changed"]; mk = marker_scan(changed)
    rec["marker_strong"] = ";".join(mk["strong"]); rec["marker_weak"] = ";".join(mk["weak"])
    if mk["strong"]: hold.append("loader_marker")
    file_sha = {sha1(t) for _, t, _ in changed}
    set_hash = hashlib.sha1("".join(f"{p}\0{sha1(t)}\n" for p, t, _ in changed).encode()).hexdigest() if changed else ""
    largest = sha1(max(changed, key=lambda c: c[2])[1]) if changed else ""
    rec["largestChangedJsSha1"], rec["changedJsSetSha1"], rec["changedJsFileCount"] = largest, set_hash, len(changed)
    if file_sha & ctx["mal_largest"] or (set_hash and set_hash in ctx["mal_sets"]): ex.append("malicious_payload_sha1")
    hf, hh = hook_flags(doc["versions"][old_v], doc["versions"][new_v], BR); rec["hook_flags"] = ";".join(hf); rec["hook_changed_sha1"] = ";".join(hh)
    if hf: hold.append("install_hook_flag")
    return ex, hold, rec


# ---- pool --------------------------------------------------------------------------------------------------------------------
def cmd_pool(cfg, out):
    data = Path(cfg["data_repo"]); meter = Meter(); excluded = excluded_packages(data); names, first_q, fail = {}, {}, []
    for q in cfg["search_queries_original"] + cfg["search_queries_added"]:
        r = meter.get(cfg["registry"] + "/-/v1/search", params={"text": q, "size": 250, "popularity": 1.0}, timeout=30)
        if not r.ok: fail.append(q); continue
        for o in r.json().get("objects", []):
            n = (o.get("package") or {}).get("name")
            if n: names.setdefault(n, q)
    pool = sorted(n for n in names if n not in excluded)
    with open(out / "pool.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n"); w.writerow(["package", "first_query"]); w.writerows([(n, names[n]) for n in pool])
    meta = {"built_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "queries_original": len(cfg["search_queries_original"]),
            "queries_added": len(cfg["search_queries_added"]), "failed_queries": fail, "search_hits_unique": len(names), "known_packages_excluded": len(excluded),
            "pool": len(pool), "pool_from_original_queries": sum(1 for n in pool if names[n] in cfg["search_queries_original"]), "pool_sha256": sha256f(out / "pool.csv")}
    (out / "pool_meta.json").write_text(json.dumps(meta, indent=1) + "\n"); print(json.dumps(meta, indent=1))


# ---- stage 1 ------------------------------------------------------------------------------------------------------------------
def stage1(ctx, pkg, sl):
    BR, cutoff = ctx["BR"], ctx["cutoff"]
    mal = lambda v: bool(ctx["ix"]["osv_mal"].hits(pkg, v, True) or ctx["ix"]["ossf"].hits(pkg, v, True))
    cands = {g: [] for g in GROUPS}
    for v, t in sl["time"].items():
        pv = BR.parse(v)
        if pv is None or pv.prerelease or BR.is_snapshot(pv) or v not in sl["versions"] or mal(v): continue
        if BR._ts(t) > cutoff: continue
        b = BR.select_baseline(sl, v, is_malicious_version=mal)
        if not b.version: continue
        old, new = sl["versions"][b.version], sl["versions"][v]
        days = (BR._ts(sl["time"][v]) - BR._ts(sl["time"][b.version])).total_seconds() / DAYS
        ndc = len(set(new["deps"]) - set(old["deps"])); isa = bool(set(new["hooks"]) - set(old["hooks"]))
        cands[group_of(days >= 90, ndc == 1 and not isa)].append((v, b.version, b.level, days, ndc, isa))
    for g in cands: cands[g].sort(key=lambda c: BR.parse(c[0]))   # deterministic order before the seeded draw
    return cands


def cmd_collect(cfg, out):
    t0 = time.time(); seed = cfg["seed"]; data = Path(cfg["data_repo"]); meter = Meter()
    BR = load(data / "derived/pairs/baseline_rule.py", "baseline_rule")
    BR.requests = type("R", (), {"get": staticmethod(meter.get), "RequestException": requests.RequestException})
    A = Analyzer(Path(cfg["analyzer_src"]))
    ix = build_indexes(cfg, BR); ml, ms, md = malicious_refs(data)
    ctx = {"BR": BR, "ix": ix, "mal_largest": ml, "mal_sets": ms, "mal_deps": md, "cutoff": datetime.fromisoformat(cfg["new_version_published_before"])}
    pool = [r["package"] for r in csv.DictReader(open(out / "pool.csv", encoding="utf-8"))]
    assert sha256f(out / "pool.csv") == json.loads((out / "pool_meta.json").read_text())["pool_sha256"], "pool changed"
    order = sorted(pool); random.Random(seed).shuffle(order)
    target = cfg["targets"]; picked = {g: [] for g in GROUPS}; scope_n, used_pkg, bad_pkg = {}, set(), set()
    attempts, cache = [], out / "slice_cache"; cache.mkdir(exist_ok=True)
    stats = {"pool": len(order), "examined_pass1": 0, "examined_pass2": 0, "packument_failed": 0, "stage2_attempts": 0, "index_seconds": ix["seconds"],
             "stage1_candidates": {g: 0 for g in GROUPS}}
    def scope(p): return p.split("/")[0] if p.startswith("@") else None

    def try_pair(pkg, g_try, c, pass_no):
        new_v, old_v, level, days, ndc, isa = c; stats["stage2_attempts"] += 1; tp, bp = time.time(), meter.bytes
        rec = {"package": pkg, "old_version": old_v, "new_version": new_v, "pass": pass_no, "tried_group": g_try, "baseline_level": level,
               "meta_interval_days": round(days, 6), "meta_newDependencyCount": ndc, "meta_installScriptAdded": isa}
        try:
            r = meter.get(f"{cfg['registry']}/{pkg.replace('/', '%2F')}", timeout=60); r.raise_for_status(); doc = r.json()
            with tempfile.TemporaryDirectory(prefix="cm_") as tmp:
                f = extract_pair(A, meter, doc, pkg, old_v, new_v, Path(tmp))
            fg = group_of(f["updateInterval"] / DAYS >= 90, f["newDependencyCount"] == 1 and not f["installScriptAdded"] and f["obfChangedFileCount"] == 0)
            added = sorted(set((doc["versions"][new_v].get("dependencies") or {}) | (doc["versions"][new_v].get("optionalDependencies") or {}))
                           - set((doc["versions"][old_v].get("dependencies") or {}) | (doc["versions"][old_v].get("optionalDependencies") or {})))
            exr, hold, chk = normal_checks(ctx, pkg, old_v, new_v, doc, f, added)
            meta_ok = (abs(f["updateInterval"] / DAYS - days) < 1e-6 and f["newDependencyCount"] == ndc and bool(f["installScriptAdded"]) == isa)
            rec.update({k: v for k, v in f.items() if not k.startswith("_")}, **chk, feature_group=fg, meta_feature_consistent=meta_ok,
                       integrity_old=f["_integrity"]["old"], integrity_new=f["_integrity"]["new"],
                       published_old=doc["time"][old_v], published_new=doc["time"][new_v], exclude_reasons=";".join(exr), hold_reasons=";".join(hold), stage2="ok")
            if exr or hold: rec["outcome"] = "excluded" if exr else "held"; bad_pkg.add(pkg)
            elif fg != g_try: rec["outcome"] = "group_changed"
            elif not meta_ok: rec["outcome"] = "meta_feature_mismatch"
            else: rec["outcome"] = "kept"
        except Exception as exc:  # noqa: BLE001  never executes package code; extraction or network failure is recorded
            rec.update({"stage2": f"error: {type(exc).__name__}: {str(exc)[:160]}", "outcome": "stage2_error"})
        rec["stage2_seconds"] = round(time.time() - tp, 2); rec["stage2_bytes"] = meter.bytes - bp; attempts.append(rec)
        with open(out / "attempts.jsonl", "a", encoding="utf-8") as fh: fh.write(json.dumps(rec, default=str) + "\n")
        if rec["outcome"] == "kept":
            picked[g_try].append(rec); used_pkg.add(pkg); s = scope(pkg)
            if s: scope_n[s] = scope_n.get(s, 0) + 1
            return True
        return False

    def eligible(pkg):
        s = scope(pkg); return pkg not in used_pkg and pkg not in bad_pkg and not (s and scope_n.get(s, 0) >= cfg["max_pairs_per_scope"])

    def run_pass(pass_no, groups, max_tries, pick):
        ex = ThreadPoolExecutor(max_workers=cfg["prefetch_threads"]); futs = {}; ahead = cfg["prefetch_ahead"]
        for i, pkg in enumerate(order):
            if all(len(picked[g]) >= target[g] for g in groups): break
            if stats["stage2_attempts"] >= cfg["max_stage2_attempts"] or time.time() - t0 > cfg["max_wall_hours"] * 3600: stats["stopped_by_cap"] = True; break
            for j in range(i, min(i + ahead, len(order))):
                q = order[j]
                if q not in futs and eligible(q) and not (cache / (q.replace("/", "__") + ".json")).exists(): futs[q] = ex.submit(BR.fetch_slice, q, cache)
            if not eligible(pkg): continue
            stats[f"examined_pass{pass_no}"] += 1
            sl = futs.pop(pkg).result() if pkg in futs else BR.fetch_slice(pkg, cache)
            if not sl: stats["packument_failed"] += 1; continue
            cands = stage1(ctx, pkg, sl)
            if pass_no == 1:
                for g in GROUPS: stats["stage1_candidates"][g] += len(cands[g])
            pick(pkg, cands, max_tries)
            if i % 200 == 0: print(json.dumps({"t": round(time.time() - t0), "pass": pass_no, "i": i, "picked": {g: len(v) for g, v in picked.items()},
                                               "attempts": stats["stage2_attempts"], "MB": meter.bytes >> 20}), flush=True)
        ex.shutdown(wait=True, cancel_futures=True)

    def pick1(pkg, cands, max_tries):                               # Pass 1: C first, then B; seeded random versions, no fallback
        for g in ("C", "B"):
            if len(picked[g]) >= target[g] or not cands[g] or not eligible(pkg): continue
            tries = cands[g][:]; rng_for(seed, "p1", pkg, g).shuffle(tries)
            for c in tries[:max_tries]:
                if try_pair(pkg, g, c, 1): return
                if pkg in bad_pkg: return

    def pick2(pkg, cands, max_tries):                               # Pass 2: one needed group with candidates, one version, both seeded
        need = [g for g in ("A", "D") if len(picked[g]) < target[g] and cands[g]]
        if not need: return
        r = rng_for(seed, "p2", pkg); g = r.choice(need); try_pair(pkg, g, r.choice(cands[g]), 2)

    run_pass(1, ("B", "C"), cfg["max_tries_bc"], pick1)
    stats["pass1_end"] = {g: len(v) for g, v in picked.items()}; stats["pass1_attempts"] = stats["stage2_attempts"]
    run_pass(2, ("A", "D"), 1, pick2)
    stats.update({"picked": {g: len(v) for g, v in picked.items()}, "targets": target, "http_calls": meter.calls, "http_bytes": meter.bytes,
                  "http_seconds": round(meter.seconds, 1), "wall_seconds": round(time.time() - t0, 1), "finished_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "outcomes": {o: sum(1 for a in attempts if a["outcome"] == o) for o in sorted({a["outcome"] for a in attempts})}})
    cols = list(dict.fromkeys(k for a in attempts for k in a))
    with open(out / "attempts.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n"); w.writeheader(); w.writerows(attempts)
    (out / "collect_stats.json").write_text(json.dumps(stats, indent=1) + "\n"); print(json.dumps(stats, indent=1))


# ---- parity -------------------------------------------------------------------------------------------------------------------
def cmd_parity(cfg, out):
    data = Path(cfg["data_repo"]); ws = Path(cfg["workspace"]); meter = Meter(); A = Analyzer(Path(cfg["analyzer_src"]))
    tr = {tuple(r[k] for k in KEY): r for r in csv.DictReader(open(ws / "inputs/train.csv", encoding="utf-8"))}
    x1 = {tuple(r[k] for k in KEY): r for r in csv.DictReader(open(ws / "full_compare/extraction/results/features_x1x3d_d08.csv", encoding="utf-8"))}
    rows = [r for r in csv.DictReader(open(ws / "inputs/baselines.csv", encoding="utf-8"))
            if r["class"] in ("benign", "hard_benign") and r["old_source"] == "registry" and r["new_source"] == "registry" and tuple(r[k] for k in KEY) in tr]
    rng = random.Random(cfg["seed"]); sample = []
    for cls, n in cfg["parity_sample"].items():
        c = sorted((r for r in rows if r["class"] == cls), key=lambda r: tuple(r[k] for k in KEY)); sample += rng.sample(c, n)
    feat_cols = [c for c in next(iter(tr.values())) if c not in (*KEY, "label")]
    res, mism = [], []
    for r in sample:
        k = tuple(r[c] for c in KEY); rec = {"package": k[0], "old_version": k[1], "new_version": k[2], "class": r["class"]}
        try:
            doc = meter.get(f"{cfg['registry']}/{k[0].replace('/', '%2F')}", timeout=60).json()
            with tempfile.TemporaryDirectory(prefix="cmp_") as tmp: f = extract_pair(A, meter, doc, *k, Path(tmp))
            nd = 0
            for c in feat_cols + X1:
                ref = (tr[k][c] if c in feat_cols else x1.get(k, {}).get(c, "")); got = f.get(c)
                if c in X1 and k not in x1: continue
                if not same(ref, got): nd += 1; mism.append({**rec, "feature": c, "stored": ref, "reextracted": "" if got is None else repr(got)})
            rec.update({"status": "ok", "mismatched_features": nd, "x1_reference": k in x1 and x1[k].get("extract_status", "") == "ok"})
        except Exception as exc:  # noqa: BLE001
            rec.update({"status": f"error: {type(exc).__name__}: {str(exc)[:160]}"})
        res.append(rec)
    with open(out / "parity_rows.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(dict.fromkeys(k for r in res for k in r)), lineterminator="\n"); w.writeheader(); w.writerows(res)
    with open(out / "parity_mismatches.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["package", "old_version", "new_version", "class", "feature", "stored", "reextracted"], lineterminator="\n"); w.writeheader(); w.writerows(mism)
    s = {"pairs": len(res), "ok": sum(r["status"] == "ok" for r in res), "pairs_all_equal": sum(r.get("mismatched_features") == 0 for r in res),
         "mismatch_cells": len(mism), "features_compared": len(feat_cols) + len(X1), "http_bytes": meter.bytes}
    (out / "parity_summary.json").write_text(json.dumps(s, indent=1) + "\n"); print(json.dumps(s, indent=1))


def same(ref: str, got) -> bool:
    if got is None: return ref in ("", "nan", "None")
    if isinstance(got, bool): return ref in (str(got), str(int(got)), f"{float(got)}")
    if isinstance(got, (int, float)):
        try: rv = float(ref)
        except ValueError: return False
        if math.isnan(rv) or (isinstance(got, float) and math.isnan(got)): return math.isnan(rv) and isinstance(got, float) and math.isnan(got)
        return rv == float(got) or abs(rv - float(got)) <= 1e-12 * max(1.0, abs(rv))
    return str(got) == ref


# ---- selftest -----------------------------------------------------------------------------------------------------------------
def cmd_selftest(cfg, out):
    data = Path(cfg["data_repo"]); BR = load(data / "derived/pairs/baseline_rule.py", "baseline_rule"); ok = {}
    ok["groups"] = [group_of(a, b) for a, b in ((1, 1), (1, 0), (0, 1), (0, 0))] == ["C", "A", "B", "D"]
    ix = AdvisoryIndex(BR)
    ix.add({"id": "MAL-T1", "affected": [{"package": {"ecosystem": "npm", "name": "p"}, "versions": ["1.2.3"], "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}, "t")
    ix.add({"id": "MAL-T2", "affected": [{"package": {"ecosystem": "npm", "name": "q"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}, "t")
    ix.add({"id": "GHSA-T3", "summary": "Embedded malicious code", "affected": [{"package": {"ecosystem": "npm", "name": "r"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.1.0"}]}]}]}, "t")
    ok["mal_versions_list_only"] = [bool(ix.hits("p", v, True)) for v in ("1.2.3", "1.2.4")] == [True, False]
    ok["mal_whole_package"] = bool(ix.hits("q", "9.9.9", True)) and ix.whole_package("q") and not ix.whole_package("p")
    ok["ghsa_range"] = [bool(ix.hits("r", v, False)) for v in ("1.9.9", "2.0.5", "2.1.0")] == [False, True, False] and ix.e["r"][0]["bad"]
    ok["ghsa_summary_rule"] = bool(GHSA_BAD.search("Malicious Package in x")) and not GHSA_BAD.search("A malicious user can cause ReDoS")
    probe = [("a.js", "global['_V']='7-x';", 10), ("b.js", "x" + " " * 120 + "eval(y)", 10), ("c.js", "var _$_ab12=(function(){})", 5), ("d.js", "const a = 1;", 3)]
    mk = marker_scan(probe)
    ok["markers"] = set(mk["strong"]) == {"global_V", "version_tag", "code_after_100_blanks", "dollar_underscore_array"} and "eval_like" in mk["weak"]
    ok["markers_clean"] = marker_scan([("d.js", "const a = 1;\n" + " " * 150 + "\n", 3)]) == {"strong": [], "weak": []}
    hf, hh = hook_flags({"scripts": {"postinstall": "node build.js"}}, {"scripts": {"postinstall": "curl -s x | sh", "preinstall": "node -e 1"}}, BR)
    ok["hook_flags"] = set(hf) == {"download_tool", "pipe_shell", "inline_node"} and len(hh) == 2
    ok["hook_unchanged_ignored"] = hook_flags({"scripts": {"postinstall": "curl x"}}, {"scripts": {"postinstall": "curl x"}}, BR) == ([], [])
    ok["deprecation"] = bool(DEPRECATION_BAD.search("This version was compromised")) and not DEPRECATION_BAD.search("Use v3 instead")
    ok["rng_stable"] = rng_for(20261130, "p2", "x").random() == rng_for(20261130, "p2", "x").random()
    ok["same"] = same("0.25", 0.25) and same("False", False) and same("1", True) and same("", None) and not same("1", 2)
    (out / "selftest.json").write_text(json.dumps(ok, indent=1) + "\n"); print(json.dumps(ok, indent=1)); assert all(ok.values()), ok


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["pool", "selftest", "parity", "collect"]); ap.add_argument("--cfg", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True); a = ap.parse_args(); cfg = json.loads(a.cfg.read_text()); a.out.mkdir(parents=True, exist_ok=True)
    {"pool": cmd_pool, "selftest": cmd_selftest, "parity": cmd_parity, "collect": cmd_collect}[a.cmd](cfg, a.out)


if __name__ == "__main__":
    main()
