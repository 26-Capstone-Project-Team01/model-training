#!/usr/bin/env bash
# Reproduce the FPR overshoot analysis from the stored 10-seed run (read-only: no training, no Test).
# RUN = experiments/d08_seed10_stability/stageA of this branch; OUT = new dir; PY = Python 3.13.18 with code/requirements.txt
set -euo pipefail
RUN=${1:?seed10 stageA}; OUT=${2:?output dir}; PY=${PY:-python3}; C=$(cd "$(dirname "$0")/code" && pwd)
"$PY" -I -B "$C/analyze_fpr_overshoot.py" --run "$RUN" --out "$OUT"
"$PY" -I -B "$C/permutation_test.py" --run "$RUN" --out "$OUT" --n 1000
