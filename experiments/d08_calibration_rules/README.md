# Calibration 규칙 R0·R1·R2 비교 (Validation 전용)

브랜치 `exp/d08-g2g-recovery`. 사전 등록 `PLAN.md`. 결과 `REPORT.md`. 저장된 10 seed CV 점수만 사용(재학습·Test 없음).

| 경로 | 내용 |
|---|---|
| `PLAN.md` | 사전 등록(규칙 정의, R2 가정, 지표, 기술적 후보 기준) |
| `code/compare_rules.py` | 규칙별 k·임계값 계산, 가드, Validation 지표, 기준 판정 |
| `results/thresholds_rules.json`, `cells.csv` | 셀(seed × fold × 모델 × 목표 × 규칙)별 k, 정확한 임계값, calibration FP, 경계 동점, 기대 FPR, P(FPR ≤ 목표) |
| `results/metrics_by_seed.csv`, `summary.csv`, `criteria.csv`, `c1_by_seed.csv`, `guards.json` | seed별 지표, 요약, 3% 기준 판정, C1 오탐, 가드 |
| `run.sh`, `code/requirements.txt` | 재현(Python 3.13.18, numpy 2.5.3, pandas 3.0.6, scipy 1.18.1) |
재현: `PY=.venv/bin/python bash run.sh <WS> <이 브랜치의 experiments/d08_seed10_stability/stageA> <출력 폴더>`. 두 번 실행한 결과가 바이트 단위로 같았다.
