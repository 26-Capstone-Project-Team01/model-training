# D08 G2g 28개 vs 27개 Feature 모델 비교 (복구 실험)

브랜치 `exp/d08-g2g-recovery`. 기존 브랜치·실험 폴더·데이터는 수정하지 않는다. 결과와 이전 기록 비교: `REPORT.md`.
그룹은 같은 브랜치의 `experiments/d08_g2g_recovery`(G2g, Hidden-loader 46쌍)를 쓴다.

## 1. 구성
| 경로 | 내용 |
|---|---|
| `code/run_f28_f27.py` | stage A: 재현 가드, G2g 5-fold CV, 최종 학습, 임계값 잠금(Test 미접근) |
| `code/eval_f28_f27.py` | stage B: Validation 지표와 잠금 임계값으로 Test 684 1회 평가 |
| `code/requirements.txt` | 라이브러리 버전 고정(Python 3.13.18) |
| `run_f28_f27.sh` | 전체 재현 |
| `stageA/lock.json`, `lock.sha256` | 잠금: Feature 목록, 가드 결과, 최종 임계값, 모델·입력 해시, 환경 |
| `stageA/models/` | `A_full28_noObfNew__seed*.txt`, `B_no_interval27__seed*.txt` (LightGBM) |
| `stageA/thresholds.json`, `thresholds.csv` | CV·최종 임계값(정확한 값은 JSON. CSV를 읽을 때는 `float_precision="round_trip"` 필수) |
| `stageA/scores_dev.csv` | CV calibration·validation 점수와 최종 calibration 점수 |
| `stageA/cell_assignment.csv.gz`, `final_calibration_assignment.csv` | 셀별 fit/calibration/validation 배정(두 모델 공통) |
| `stageA/dev_rows.csv`, `training_log.csv` | 개발 데이터 행 정보(G2g 그룹·fold), 학습 기록 |
| `stageB/metrics_by_seed.csv`, `metrics_mean_std.csv` | Validation·Test(684/674/new10/mastra 제외) 지표 |
| `stageB/campaign_recall.csv` | 캠페인별 Recall과 Wilson CI |
| `stageB/mastra_rspack_pairs.csv`, `test_scores.csv` | mastra·rspack-vant 쌍별 탐지, Test 점수 |
| `legacy/DIAGNOSTIC_ONLY_invalid_default_parser_thresholds_metrics.csv` | **오류 진단 전용, 유효한 결과 아님.** `pd.read_csv` 기본 파서로 다시 읽어 정밀도가 어긋난 임계값·점수로 계산한 지표(보고서 5절). 성능 비교·결론에 쓰지 않는다 |
| `guards/final12_rerun_check.json` | 기존 최종 12모델 재실행 일치 확인 |

## 2. 실행 환경
```
uv venv --python 3.13.18 .venv
VIRTUAL_ENV=.venv uv pip install -r code/requirements.txt
```

## 3. 재현
```
PY=.venv/bin/python bash run_f28_f27.sh <WS> <브랜치의 experiments/d08_g2g_recovery> <출력 폴더>
```
stage A는 Test를 읽지 않고 가드 G1~G5가 모두 통과해야 잠금 파일을 쓴다. 점수·임계값 CSV는 반드시 `float_precision="round_trip"`으로 읽는다(`pd.read_csv` 기본 파서는 정확히 반올림하지 않는다, REPORT 5절). stage B는 잠금·모델·임계값 해시를 확인한 뒤 Test를 한 번 평가한다.

## 4. 작업공간(WS) 구성
`experiments/d08_g2g_recovery/README.md` 4절의 구성에 다음을 더한다(세 브랜치에서 꺼내 둔다, merge 불필요).
```
<WS>/final_g2f/final_train.py    <- exp/d08-g2f-final-test: experiments/d08_g2f_final_test/final_train.py
<WS>/full_compare/               <- exp/d08-full-model-compare: experiments/d08_full_compare/ 전체
                                    (run_compare.py, eval_compare.py, extraction/results/features_x1x3d_d08.csv, stageA/)
<WS>/test_input/test.csv         <- 데이터 저장소 D08 2c48bd83: derived/splits/test.csv (sha256 21a7c19e…)
```
`run_compare.py`에서는 X1 목록과 `feature_sets()`만, `eval_compare.py`에서는 `metrics()`만 가져다 쓴다.
