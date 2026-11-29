# G2g 28·27개 모델 Feature 결측치·정상 데이터 편향 감사

브랜치 `exp/d08-g2g-recovery`. 읽기 전용 분석(학습 없음, 모델·데이터·임계값·그룹 배정 변경 없음). 결과와 해석: `REPORT.md`. 추가 데이터 계획: `DATA_PLAN.md`.

## 1. 구성
| 경로 | 내용 |
|---|---|
| `code/analyze_missing_and_bias.py` | 결측 사유 분류·검증, HB 2쌍 상세, 정상 편향 집계, 계획 그룹 비율 |
| `code/requirements.txt`, `run_audit.sh` | 환경, 재현 실행 |
| `results/missing_cells.csv` | 결측 셀 전체(행 × Feature, 사유) |
| `results/missing_reconciliation_by_feature.csv` | Feature·집합별 원자료 빈 칸 수 = 분류 셀 수 검증 |
| `results/missing_row_patterns_exclusive.csv` | 상호 배타적인 행 집계(사유 조합) |
| `results/missing_by_set_era_class.csv`, `missing_by_feature.csv` | 집합·era·class별, Feature별 집계(사유별 행 수는 중복 집계) |
| `results/hb_x1_failure_pairs_features.csv`, `hb_x1_failure_pairs_assignment_scores.csv` | HB 추출 실패 2쌍의 Feature, seed·fold별 배정, 점수, 판정 |
| `results/bias_C1_normal_pairs.csv` | 조건 C1 정상 14쌍 |
| `results/bias_flag_rates_by_seed.csv`, `bias_flag_rates_mean.csv` | 조건 C1~C4 × 집합 × class × 모델 × seed × 목표 FPR 오탐 수·비율 |
| `results/bias_population_interval.csv` | 조건별 표본 수와 updateInterval 분위수 |
| `results/plan_group_prevalence_existing_normals.csv` | 계획 그룹 A~D의 기존 정상 내 비율 |
| `results/summary.json` | 요약(검증 결과 포함) |

## 2. 재현
```
uv venv --python 3.13.18 .venv && VIRTUAL_ENV=.venv uv pip install -r code/requirements.txt
PY=.venv/bin/python bash run_audit.sh <WS> <이 브랜치의 experiments/d08_g2g_f28_f27> <출력 폴더>
```
WS 구성은 `experiments/d08_g2g_f28_f27/README.md` 4절. 점수·임계값 CSV는 `float_precision="round_trip"`, 임계값은 `thresholds.json`으로 읽는다. 두 번 실행한 결과가 바이트 단위로 같았다.

## 3. 해석 주의
- 조건 C1 정상은 14쌍(Validation 11, Test 3)뿐이다. 오탐 비율은 서비스 FPR이 아니며 전체 npm 업데이트로 일반화하지 않는다.
- Validation·Test 합산 78.6%는 참고용 진단값이다.
- HB 2쌍에 오탐이 없었다는 것은 학습 영향이 없었다는 증거가 아니다.
