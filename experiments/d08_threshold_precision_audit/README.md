# exp/d08-full-model-compare 임계값 정밀도 감사

브랜치 `exp/d08-g2g-recovery`. 기존 브랜치·실험 파일은 수정하지 않는다. 신규 학습 없음, Test로 임계값을 정하지 않음. 결과와 판단: `REPORT.md`.

## 1. 구성
| 경로 | 내용 |
|---|---|
| `code/verify_threshold_precision.py` | 임계값 비교, 셀별 calibration FP, stage B 재현(기본 파서), 정확한 재계산, 29개 모델 재추론 교차 확인 |
| `code/analyze_impact.py` | 수정 전후 비교와 목표 FPR별 순위(Recall, FPR≤목표 Recall, HB FPR, Macro) |
| `code/requirements.txt`, `run_audit.sh` | 환경, 재현 실행 |
| `results/final_thresholds_lost_precision.csv` | 정밀도 손실 최종 임계값 143개(모델·seed·목표, ulp 차이, calibration FP 변화) |
| `results/threshold_cells.csv` | CV·최종 1,224개 셀의 기본 파서/정확한 임계값과 calibration FP |
| `results/metrics_before_after_by_seed.csv` | 변형별 지표: `original_stageB`(기본 파서), `corrected_exact`(Validation), `corrected_stored_scores`(Test, 34개), `corrected_reinferred`(Test, 29개) |
| `results/before_after_by_seed.csv`, `before_after_mean.csv` | 수정 전후 Recall·FPR·HB FPR·Macro·TP/FP 차이 |
| `results/rankings_before_after.csv` | 목표 FPR·기준별 34개 모델 순위 전후 |
| `results/campaign_recall_before_after.csv` | 캠페인별 Recall 전후 |
| `results/test_score_reinference_diff.csv` | 재추론 Test 점수와 저장 점수의 차이(29개 모델) |
| `results/summary.json`, `impact_summary.json` | 요약 |

## 2. 재현
```
uv venv --python 3.13.18 .venv && VIRTUAL_ENV=.venv uv pip install -r code/requirements.txt
PY=.venv/bin/python bash run_audit.sh <WS> <출력 폴더>
```
WS 구성은 `experiments/d08_g2g_f28_f27/README.md` 4절(`full_compare/`에 `exp/d08-full-model-compare`의 `experiments/d08_full_compare/` 전체,
`final_g2f/final_train.py`, `test_input/test.csv`, `inputs/`, `run_m1m4.py`, `pr13_snapshot.py`). 두 번 실행한 결과가 바이트 단위로 같았다.

## 3. 검증 범위
29개 모델(LightGBM 24, C5 4, B3|D06)은 저장 모델로 재추론까지 확인했다. full35_lr·full35_mlp(D06/D08)와 B3|D08 5개는 모델 파일이 보존되지 않아 저장 점수로만 확인했다.
