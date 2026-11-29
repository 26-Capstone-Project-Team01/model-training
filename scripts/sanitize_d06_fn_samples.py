"""Replace raw install-hook command strings in results/fn_analysis/d06_fn_samples.csv with hash-based identifiers.

Rule (same as the G2f sanitisation, experiments/d08_g2f_group_leakage/code/build_preserve_minimal.py on exp/d08-g2f-group-leakage):
  each hook entry "<key>=<command>" of addedInstallHooks becomes "<key>=<redacted sha1:H>", H = sha1("<key>=<command>")[:16].
  Entries are separated where ";preinstall=", ";install=" or ";postinstall=" begins; the key name and entry order are kept,
  so rows stay identifiable and equal commands stay equal (same tag). Empty values stay empty.
Only the addedInstallHooks column changes. Every other column, the header, the row count, the row order and the bytes of rows
without hooks stay identical; the script verifies this and refuses to write otherwise. No original command text is printed or logged.
Note: this sanitises the current file only. Earlier commits keep the original text in Git history; removing it from history is a
separate decision (history rewrite) and is not done here.
Usage: python -I -B scripts/sanitize_d06_fn_samples.py [--check]   (--check: verify an already sanitised file, write nothing)
"""
from __future__ import annotations
import argparse, csv, hashlib, io, json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV = ROOT / "results/fn_analysis/d06_fn_samples.csv"
LOG = ROOT / "results/fn_analysis/SANITISATION_LOG.json"
COLUMN = "addedInstallHooks"
KEYS = ("preinstall", "install", "postinstall")
ENTRY_START = re.compile(r"(?:^|;)(?=(?:%s)=)" % "|".join(KEYS))
TAG = re.compile(r"^(?:%s)=<redacted sha1:[0-9a-f]{16}>$" % "|".join(KEYS))
SUSPICIOUS = re.compile(r"https?://|webhook|gh auth token|\brm\s+-rf\b|/bin/sh|\bnc\s|curl\s|wget\s|\b(?:\d{1,3}\.){3}\d{1,3}\b")


def h(s: str) -> str: return hashlib.sha1(s.encode("utf-8")).hexdigest()[:16]


def split_entries(value: str) -> list[str]:
    cuts = [m.start() for m in ENTRY_START.finditer(value)]
    assert cuts and cuts[0] == 0, "value does not start with a hook key"
    parts = []
    for a, b in zip(cuts, cuts[1:] + [len(value)]):
        seg = value[a:b]
        parts.append(seg[1:] if seg.startswith(";") else seg)
    assert ";".join(parts) == value, "entry split does not reconstruct the value"
    return parts


def sanitise(value: str) -> str:
    if not value or value.startswith(tuple(f"{k}=<redacted sha1:" for k in KEYS)): return value
    return ";".join(f"{e.split('=', 1)[0]}=<redacted sha1:{h(e)}>" for e in split_entries(value))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--check", action="store_true"); a = ap.parse_args()
    raw = CSV.read_bytes().decode("utf-8")
    rows = list(csv.reader(io.StringIO(raw)))
    head, body = rows[0], rows[1:]; i = head.index(COLUMN)
    new = [r[:i] + [sanitise(r[i])] + r[i + 1:] for r in body]
    buf = io.StringIO(); csv.writer(buf, lineterminator="\n").writerows([head] + new); out = buf.getvalue()
    # verification (no original text is printed)
    old_lines, new_lines = raw.split("\n"), out.split("\n")
    changed = [k for k, (x, y) in enumerate(zip(body, new)) if x[i] != y[i]]
    checks = {
        "rows_equal": len(new) == len(body),
        "header_equal": out.split("\n", 1)[0] == raw.split("\n", 1)[0],
        "other_columns_identical": all(x[:i] + x[i + 1:] == y[:i] + y[i + 1:] for x, y in zip(body, new)),
        "unchanged_rows_byte_identical": all(old_lines[k + 1] == new_lines[k + 1] for k in range(len(body)) if k not in set(changed)),
        "distinct_values_preserved": len({x[i] for x in body}) == len({y[i] for y in new}),
        "same_value_same_tag": all(len({y[i] for x, y in zip(body, new) if x[i] == v}) == 1 for v in {x[i] for x in body}),
        "only_tags_remain": all(not y[i] or all(TAG.match(e) for e in y[i].split(";")) for y in new),
        "no_suspicious_text_in_column": not any(SUSPICIOUS.search(y[i]) for y in new),
    }
    log = {"file": str(CSV.relative_to(ROOT)), "column": COLUMN, "rule": "hook entry '<key>=<command>' -> '<key>=<redacted sha1:sha1(entry)[:16]>'",
           "rows": len(body), "rows_changed": len(changed), "distinct_values": len({y[i] for y in new}),
           "distinct_entries": len({e for y in new if y[i] for e in y[i].split(";")}), "checks": checks,
           "note": "Current file only. Original text remains in earlier Git commits until history is rewritten (separate decision)."}
    print(json.dumps(log, indent=1))
    assert all(checks.values()), checks
    if a.check:
        assert out == raw, "file is not in sanitised form"; return
    CSV.write_bytes(out.encode("utf-8")); LOG.write_text(json.dumps(log, indent=1, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
