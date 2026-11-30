#!/usr/bin/env bash
# Re-run the trial collection (static only; never executes package code; no model scoring).
# DATA = npm-malware-package-pairs checkout (main), ANALYZER = depbee-analyzer checkout (main), OSV = npm all.zip dump, OUT = new dir.
# Registry and OSV content change over time, so a re-run is not byte-identical; results/environment.json records this run.
set -euo pipefail
DATA=${1:?data repo}; ANALYZER=${2:?analyzer}; OSV=${3:?osv all.zip}; OUT=${4:?output dir}; PY=${PY:-python3}
"$PY" -I -B "$(cd "$(dirname "$0")/code" && pwd)/collect_trial.py" --data "$DATA" --analyzer "$ANALYZER" --osv "$OSV" --out "$OUT" --per-group 15 --max-packages 600 --seed 20261130
