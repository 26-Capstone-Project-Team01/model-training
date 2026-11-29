# D08 G2g 10 calibration seed 안정성 검증

브랜치 `exp/d08-g2g-recovery`. 사전 등록 `experiments/d08_plans/SEED10_PLAN.md`(commit `03211dd`). 결과·해석: `REPORT.md`.
기존 실험 폴더는 수정하지 않았다. Test 684는 반복 사용한 개발 평가 데이터다.

| 경로 | 내용 |
|---|---|
| `code/run_seed10.py` | stage A: 가드 G1~G7, 기존 2 seed 먼저 재현 후 신규 8 seed, 잠금(Test 미접근). `d08_g2g_f28_f27/code/run_f28_f27.py`의 함수를 그대로 import |
| `code/analyze_seed10.py` | 요약: seed 분포, 목표 충족 seed 수, A vs B 짝비교(seed별 McNemar), 방향 일관성(참고), 공격별, C1 편향, 기존 seed 순위 |
| `code/requirements.txt`, `run_seed10.sh` | 환경, 전체 재현 |
| `stageA/lock.json`, `lock.sha256`, `thresholds.json`, `thresholds.csv` | 잠금(seed 목록, 가드 결과, 모델·입력 해시), 정확한 임계값 |
| `stageA/models/` | 최종 모델 20개(A·B × seed 10). CV 모델 100개는 저장하지 않고 해시를 `training_log.csv`에 남김 |
| `stageA/scores_dev.csv`, `cell_assignment.csv.gz`, `final_calibration_assignment.csv`, `dev_rows.csv`, `training_log.csv` | 점수(%.17g), 셀 배정, 개발 행(P 정화본) |
| `stageB/` | `eval_f28_f27.py`(수정 없음)의 출력: seed별 지표, 캠페인, mastra/rspack 쌍별, Test 점수 |
| `analysis/` | `metrics_summary.csv`, `target_compliance.csv`, `paired_a_vs_b.csv`, `direction_consistency.csv`, `campaign_recall_summary.csv`, `mastra_rspack_by_seed.csv`, `c1_bias_by_seed.csv`, `existing_seed_rank.csv`, `summary.json` |

재현: `PY=.venv/bin/python bash run_seed10.sh <WS> <이 브랜치의 experiments> <출력 폴더>` (WS 구성: `experiments/d08_g2g_f28_f27/README.md` 4절). 두 번 실행한 산출물이 바이트 단위로 같았다(eval_log의 소요 시간 제외).
CSV 점수·임계값은 `float_precision="round_trip"`으로 읽는다.
