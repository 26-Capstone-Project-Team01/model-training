# 28개 모델(A)의 실제 FPR 목표 초과 원인 분석

브랜치 `exp/d08-g2g-recovery`. 대상 `experiments/d08_seed10_stability/stageA`(저장 점수·배정·임계값). 읽기 전용: 학습·임계값 변경·Test 사용 없음. 결과와 해석: `REPORT.md`.

| 경로 | 내용 |
|---|---|
| `code/analyze_fpr_overshoot.py` | CV 셀(seed × fold × 모델 × 목표)별 calibration 구성, 예산·임계값·경계 동점, 규칙 기대 FPR (k+1)/(n+1), Validation FPR(benign·HB), KS 검정, 분위수 |
| `code/permutation_test.py` | 셀마다 calibration·Validation 정상을 섞어 class 비율을 유지한 채 다시 나누는 층화 순열 검정(1,000회, rng seed 20261129) |
| `results/cells.csv`, `seed_pooled.csv`, `score_quantiles.csv`, `summary.json` | 셀·seed 단위 결과, benign/HB 점수 분위수, 요약 |
| `results/permutation_by_seed.csv`, `permutation_summary.json` | 순열 검정 결과 |
| `run.sh`, `code/requirements.txt` | 재현(Python 3.13.18, numpy 2.5.3, pandas 3.0.6) |

재현: `PY=.venv/bin/python bash run.sh <이 브랜치의 experiments/d08_seed10_stability/stageA> <출력 폴더>`. 저장된 결과와 바이트 단위로 같았다. 점수 CSV는 `float_precision="round_trip"`, 임계값은 `thresholds.json`으로 읽는다.
