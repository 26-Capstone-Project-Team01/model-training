#!/usr/bin/env bash
# Reproduce the feature-missingness and normal-bias audit (read-only: no training, no change to data/models/thresholds).
# WS  = recovery workspace (inputs/, test_input/test.csv, full_compare/extraction/results/features_x1x3d_d08.csv)
# EXP = experiments/d08_g2g_f28_f27 of this branch;  OUT = new directory;  PY = Python 3.13.18 with code/requirements.txt
set -euo pipefail
WS=${1:?workspace}; EXP=${2:?d08_g2g_f28_f27 dir}; OUT=${3:?output dir}; PY=${PY:-python3}
"$PY" -I -B "$(cd "$(dirname "$0")/code" && pwd)/analyze_missing_and_bias.py" --ws "$WS" --exp "$EXP" --out "$OUT"
