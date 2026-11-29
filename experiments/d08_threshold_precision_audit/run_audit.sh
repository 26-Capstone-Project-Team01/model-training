#!/usr/bin/env bash
# Reproduce the threshold-precision audit of exp/d08-full-model-compare (read-only: no training, no new thresholds).
# WS  = recovery workspace (layout: experiments/d08_g2g_f28_f27/README.md section 4; needs full_compare/ incl. stageA, stageB, models)
# OUT = new directory;  PY = Python 3.13.18 with code/requirements.txt
set -euo pipefail
WS=${1:?workspace}; OUT=${2:?output dir}; PY=${PY:-python3}
C=$(cd "$(dirname "$0")/code" && pwd)
"$PY" -I -B "$C/verify_threshold_precision.py" --ws "$WS" --out "$OUT"
"$PY" -I -B "$C/analyze_impact.py" --verify "$OUT"
