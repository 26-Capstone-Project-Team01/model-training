#!/usr/bin/env bash
# Reproduce the G2g 28- vs 27-feature comparison (stage A: CV + final + lock, then stage B: Validation + one-shot Test).
# WS  = recovery workspace (layout in README.md section 5); G2G = experiments/d08_g2g_recovery of this branch; OUT = new directory
# PY  = Python 3.13.18 with code/requirements.txt installed (e.g. uv venv --python 3.13.18 .venv && uv pip install -r code/requirements.txt)
set -euo pipefail
WS=${1:?workspace}; G2G=${2:?d08_g2g_recovery dir}; OUT=${3:?output dir}; PY=${PY:-python3}
C=$(cd "$(dirname "$0")/code" && pwd)
mkdir -p "$OUT"
"$PY" -I -B "$C/run_f28_f27.py" --ws "$WS" --g2g "$G2G" --out "$OUT/stageA"
"$PY" -I -B "$C/eval_f28_f27.py" --ws "$WS" --run "$OUT/stageA" --out "$OUT/stageB"
