#!/usr/bin/env bash
# Reproduce the R0/R1/R2 calibration-rule comparison on stored 10-seed CV scores (Validation only; no training; Test not read).
# WS = recovery workspace (needs full_compare/eval_compare.py and inputs/train.csv); RUN = experiments/d08_seed10_stability/stageA; OUT = new dir
set -euo pipefail
WS=${1:?workspace}; RUN=${2:?seed10 stageA}; OUT=${3:?output dir}; PY=${PY:-python3}
"$PY" -I -B "$(cd "$(dirname "$0")/code" && pwd)/compare_rules.py" --ws "$WS" --run "$RUN" --out "$OUT"
