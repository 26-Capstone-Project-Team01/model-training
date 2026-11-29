#!/usr/bin/env bash
# Reproduce the 10-seed stability run: stage A (guards, existing seeds first, then 8 new seeds, lock; Test not read),
# stage B (experiments/d08_g2g_f28_f27/code/eval_f28_f27.py unchanged: Validation + one-shot Test), then summaries.
# WS = recovery workspace (experiments/d08_g2g_f28_f27/README.md section 4); EXP = this branch's experiments/ dir; OUT = new dir
set -euo pipefail
WS=${1:?workspace}; EXP=${2:?experiments dir}; OUT=${3:?output dir}; PY=${PY:-python3}
C=$(cd "$(dirname "$0")/code" && pwd)
"$PY" -I -B "$C/run_seed10.py" --ws "$WS" --g2g "$EXP/d08_g2g_recovery" --f28 "$EXP/d08_g2g_f28_f27" --out "$OUT/stageA"
"$PY" -I -B "$EXP/d08_g2g_f28_f27/code/eval_f28_f27.py" --ws "$WS" --run "$OUT/stageA" --out "$OUT/stageB"
"$PY" -I -B "$C/analyze_seed10.py" --ws "$WS" --run "$OUT/stageA" --eval "$OUT/stageB" --out "$OUT/analysis"
