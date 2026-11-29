"""Replace raw install-hook command strings in results/fn_analysis/d06_fn_samples.csv with hash-based identifiers.

Rule (same as the G2f sanitisation, experiments/d08_g2f_group_leakage/code/build_preserve_minimal.py on exp/d08-g2f-group-leakage):
  each hook entry "<key>=<command>" of addedInstallHooks becomes "<key>=<redacted sha1:H>", H = sha1("<key>=<command>")[:16].
  Entries are separated where ";preinstall=", ";install=" or ";postinstall=" begins; the key name and entry order are kept,
  so rows stay identifiable and equal commands stay equal (same tag). Empty values stay empty.
  Already-sanitised detection is per entry: an entry is kept only if it is exactly a well-formed tag; raw, mixed and
  malformed values are handled entry by entry, so the function is idempotent and never re-hashes a valid tag.
Only the addedInstallHooks column changes. Every other column, the header, the row count, the row order and the bytes of rows
without hooks stay identical; the script verifies this and refuses to write otherwise. No original command text is printed or logged.
Note: this sanitises the current file only. Earlier commits keep the original text in Git history; removing it from history is a
separate decision (history rewrite) and is not done here.
Usage: python -I -B scripts/sanitize_d06_fn_samples.py [--check | --self-test]
  --check: verify an already sanitised file, write nothing; --self-test: synthetic unit cases (raw, sanitised, mixed, malformed)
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


def sanitise_entry(entry: str) -> str:
    """One hook entry. An entry already in the exact tag form is kept (no double hashing); anything else is hashed,
    including look-alikes such as a malformed tag or a tag followed by more text."""
    return entry if TAG.match(entry) else f"{entry.split('=', 1)[0]}=<redacted sha1:{h(entry)}>"


def is_sanitised(value: str) -> bool:
    """True only if the value is empty or every hook entry is a well-formed tag."""
    return not value or all(TAG.match(e) for e in split_entries(value))


def sanitise(value: str) -> str:
    """Entry-wise: well-formed tags stay, every other entry is replaced. Safe for raw, sanitised and mixed values,
    and idempotent: sanitise(sanitise(v)) == sanitise(v)."""
    if not value: return value
    return ";".join(sanitise_entry(e) for e in split_entries(value))


def self_test() -> dict:
    """Synthetic cases only (no real command text)."""
    raw1, raw2 = "preinstall=node setup.js", "postinstall=node build/x.js --flag a;b"
    t1, t2 = sanitise(raw1), sanitise("postinstall=node build/x.js --flag a")
    cases = {
        "empty_stays_empty": sanitise("") == "",
        "raw_single_is_tag": TAG.match(t1) is not None and t1.startswith("preinstall="),
        "raw_multi_all_tags": is_sanitised(sanitise(raw1 + ";" + "install=sh run.sh")),
        "sanitised_unchanged": sanitise(t1) == t1 and sanitise(t1 + ";" + t2) == t1 + ";" + t2,
        "mixed_tag_then_raw": sanitise(t1 + ";install=sh run.sh") == t1 + ";" + sanitise("install=sh run.sh"),
        "mixed_raw_then_tag": sanitise("install=sh run.sh;" + t1) == sanitise("install=sh run.sh") + ";" + t1,
        "mixed_not_detected_as_sanitised": not is_sanitised(t1 + ";install=sh run.sh"),
        "malformed_tag_is_rehashed": sanitise("preinstall=<redacted sha1:XYZ>") != "preinstall=<redacted sha1:XYZ>"
                                     and is_sanitised(sanitise("preinstall=<redacted sha1:XYZ>")),
        "tag_with_trailing_text_is_rehashed": is_sanitised(sanitise(t1 + " && curl x")) and sanitise(t1 + " && curl x") != t1 + " && curl x",
        "idempotent": all(sanitise(sanitise(v)) == sanitise(v) for v in (raw1, raw2, t1 + ";install=sh run.sh", "preinstall=<redacted sha1:XYZ>")),
        "deterministic_and_key_kept": sanitise(raw1) == sanitise(raw1) and sanitise(raw2).split("=", 1)[0] == "postinstall",
        "distinct_inputs_distinct_tags": sanitise("preinstall=a") != sanitise("preinstall=b"),
    }
    return cases


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--check", action="store_true"); ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        r = self_test(); print(json.dumps(r, indent=1)); assert all(r.values()), r; return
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
        "only_tags_remain": all(is_sanitised(y[i]) for y in new),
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
