#!/usr/bin/env bash
# usage: run.sh <d08_recovery workspace> <model-training checkout> <out dir>
set -euo pipefail
WS=$1; MT=$2; OUT=$3
python -I -B "$(dirname "$0")/code/analyze_campaign_loss.py" --ws "$WS" --run "$MT/experiments/d08_seed10_stability/stageA" \
  --rules "$MT/experiments/d08_calibration_rules/results" --out "$OUT"
