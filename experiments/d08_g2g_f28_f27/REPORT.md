# D08 G2g: 28개 vs 27개 Feature 모델 복구 보고서

작성 2026-11-29. 이전 작업 환경에서 유실된 28/27개 Feature 비교 실험을 G2g 그룹(Hidden-loader 46쌍, `experiments/d08_g2g_recovery`)으로 다시 실행했다.
D08 Test 684쌍은 이전 D08 실험에서 이미 평가에 쓰였으므로 이 문서의 Test 수치는 개발 평가다. 임계값은 calibration에서만 정했고 Test를 보고 바꾼 설정은 없다.

## 1. 조건
| 항목 | 값 |
|---|---|
| 모델 A | full28_noObfNew, D06 학습 조건 (package.json 7 + 난독화 15 + X1 6 = 28) |
| 모델 B | no_interval27 = 모델 A − `updateInterval` (package.json 6 + 난독화 15 + X1 6 = 27) |
| 학습 데이터 | D08 Train − clipper 6 = 5,338쌍, 각 셀의 fit 중 D06 행 |
| 그룹 / Fold | G2g(`merge_G2g.json`), PR #13 `components()` + 탐욕 5-fold |
| Calibration | 정상 전용 25% (CV: rng seed = cal_seed + fold, 최종: rng seed = cal_seed, Train 정상 460쌍) |
| Seed | 20261109, 20261110 |
| LightGBM | PR #13 파라미터(binary, seed 20261109, deterministic, num_threads 2), 200 rounds, 가중치 없음 |
| 임계값 | PR #13 `calibrate` ML, 목표 FPR 1·3·5%, `score >= threshold` |
| 환경 | Python 3.13.18, numpy 2.5.3, pandas 3.0.6, lightgbm 4.7.0, scikit-learn 1.9.1 (별도 venv) |

두 모델은 모든 (seed, fold) 셀에서 같은 fit/calibration/validation 행을 쓴다(`stageA/cell_assignment.csv.gz`, 최종은 `final_calibration_assignment.csv`).

## 2. 재현 가드 (모두 통과)
| 가드 | 내용 |
|---|---|
| 최종 12모델 | `exp/d08-g2f-final-test`의 `final_train.py`를 새 환경에서 다시 돌려 모델 12개·임계값·잠금 파일(`98abc772…`)이 저장본과 바이트 일치 (`guards/final12_rerun_check.json`) |
| G1 | 그룹 매핑을 인자로 받는 준비 함수가 G2f 설정에서 기존 `final_train.prepare()`와 같은 DataFrame을 만든다 |
| G2 | G2g fold·component가 `d08_g2g_recovery/folds/fold_assignment.csv`와 같다 |
| G3 | 모델 A를 G2f fold로 CV하면 `exp/d08-full-model-compare` stage A의 CV 점수와 비트 단위로 같다 |
| G4 | 모델 A 최종 모델 2개가 stage A 모델 파일과 바이트 일치, 최종 임계값이 stage A lock과 같다 → G2g 적용과 무관하게 28개 최종 모델은 이전과 동일 |
| G5 | 저장된 임계값을 다시 읽어 저장된 calibration 점수에 적용하면 모든 셀의 calibration FP 수가 재현된다 |
| 재실행 | 전체를 새 폴더에서 다시 돌리면 stage A·B 산출물이 바이트 일치(eval_log의 소요 시간 제외) |

## 3. 결과 (목표 FPR 3%, 두 seed 평균)
| 구분 | 모델 | Recall | 실제 FPR | HB FPR | 이전 기록 Recall / FPR / HB FPR |
|---|---|---|---|---|---|
| Validation (G2g CV OOF) | 28개 | 95.67% | 3.64% | 11.92% | 95.70% / 3.65% / 11.95% |
| | 27개 | 95.87% | 2.75% | 8.58% | 95.85% / 2.75% / 8.60% |
| Test 684 | 28개 | **95.76%** | **3.26%** | **7.50%** | 95.76% / 3.26% / 7.50% |
| | 27개 | **93.53%** | **1.85%** | **3.33%** | 약 93.5% / 약 1.85% / 약 3.33% |

seed별(09/10): Validation 28개 Recall 96.06/95.28, FPR 3.92/3.37, HB 12.97/10.88; 27개 95.80/95.94, 2.77/2.72, 8.79/8.37.
Test 28개 94.20/97.32, 3.04/3.48, 5.00/10.00; 27개 93.30/93.75, 2.61/1.09, 5.00/1.67.

다른 목표(두 seed 평균, Recall / FPR / HB FPR):
| 목표 | Validation 28 | Validation 27 | Test 28 | Test 27 |
|---|---|---|---|---|
| 1% | 93.36 / 0.92 / 3.56 | 93.08 / 0.65 / 1.88 | 64.73 / 0.43 / 0.00 | 82.37 / 0.98 / 0.83 |
| 5% | 96.53 / 5.55 / 15.69 | 96.01 / 3.07 / 9.00 | 97.54 / 5.87 / 14.17 | 93.75 / 2.72 / 5.00 |
전체 지표(Precision, F1, PR/ROC-AUC, Macro, Test674/new10 부분집합): `stageB/metrics_by_seed.csv`, `metrics_mean_std.csv`.

## 4. 이전 기록과의 비교
- **Test: 완전히 일치.** 28개 최종 모델이 이전 stage A와 바이트 일치하고(G4), 27개도 이전 기록과 같은 값을 낸다.
- **Validation: 0.02~0.03%p 차이.** Recall은 두 seed 합 6,998행 중 약 2행, HB FPR은 478행 중 1행 미만에 해당하는 크기다.
  FPR(134/3,676 = 3.645%)은 합산 기준으로 3.65%가 되어 이전 값과 맞는다. 셀 평균·합산 등 집계 방식을 바꿔도 Recall 95.70%, HB 11.95%가 정확히 나오지는 않았다.
  이전 실행 산출물이 없어 원인을 확정할 수 없다. Test가 일치하므로 모델·임계값 절차 차이는 아닌 것으로 본다.
- **G2g 1쌍 변경(45 → 46쌍)의 영향은 집계에만 있다.**
  rand-user-agent 1.0.110은 같은 패키지의 다른 행과 이미 같은 component라 fold·component·fit/calibration 배정이 45쌍 기준과 같다(`d08_g2g_recovery` 보고서 4절).
  따라서 모델과 점수, Recall·FPR·HB FPR은 45쌍 기준과 같고, 바뀌는 것은 이 행이 Hidden-loader 캠페인에 들어가는지(Macro 집계)뿐이다.
  Validation Macro Campaign Recall(K=14), 46쌍 / 45쌍 라벨: 3% 28개 55.20% / 55.16%, 27개 60.05% / 60.09%; 1% 40.39 / 40.43, 37.80 / 37.83; 5% 70.28 / 70.17, 61.02 / 61.06 (`macro_campaign_recall_45label`).
  Test에는 이 행이 없으므로 Test Macro는 영향이 없다.

## 5. 임계값 정밀도 문제와 처리
> **정정(2026-11-29):** 처음 기록한 원인("pandas `to_csv` 기본 형식이 유효숫자 16자리로 저장해 1 ulp가 사라진다")은 틀렸다.
> `to_csv`는 값을 정확히(최단 왕복 표현) 쓴다. 정밀도는 **`pd.read_csv` 기본 C 파서로 다시 읽을 때** 사라진다(정확히 반올림하지 않아 수 ulp 어긋남).
> 검증: `experiments/d08_threshold_precision_audit`.
- PR #13 `calibrate`는 임계값을 경계 점수보다 1 ulp 큰 값(`nextafter(boundary, +inf)`)으로 정해 경계 동점을 음성으로 둔다.
  CSV에 쓴 임계값과 점수를 `pd.read_csv` 기본 파서로 읽으면 이 1 ulp 차이가 사라지거나 어긋나 임계값이 경계 점수 이하로 읽히고, 경계 동점이 양성이 된다.
- 27개 모델은 `updateInterval`이 빠지며 정상 쌍 다수가 같은 점수를 가진다(seed 20261109 최종 calibration 460쌍 중 82쌍이 같은 점수). 그래서 영향이 컸다.
  기본 파서로 다시 읽은 임계값·점수를 쓰면 27개 3% seed 20261109의 최종 calibration FP가 8 → 90, Test FPR이 2.61% → 22.6%가 된다
  (`legacy/DIAGNOSTIC_ONLY_invalid_default_parser_thresholds_metrics.csv`, **오류 진단 전용이며 유효한 결과가 아니다**).
- 처리: 점수·임계값을 다시 읽을 때 `float_precision="round_trip"`을 쓰고, 정확한 임계값을 `thresholds.json`에도 저장했다.
  저장 시 `%.17g`도 적용했으나 원인 해결에 필요한 것은 정확한 재로딩이다(`to_csv` 기본 형식도 정확하다).
- **G5 가드는 그대로 유효하다.** G5는 `thresholds.json`과 `round_trip`으로 다시 읽은 임계값·calibration 점수로 모든 셀의 calibration FP를 재현하는지 확인한다.
  즉 "저장 후 정확한 재로딩"을 검사하며, 원인 설명 정정과 무관하게 같은 결과(통과)다. 이 문제는 calibration 데이터만으로 확인되며 Test 결과로 정한 것이 아니다. 모델·임계값 값 자체는 바뀌지 않았다.
  정확한 임계값을 쓴 결과가 이전 기록의 27개 Test 값과 맞는다.
- `code/run_f28_f27.py` 15~17행 docstring에는 정정 전 설명("default CSV float format (16 significant digits)")이 남아 있다.
  이 파일의 sha256은 `stageA/lock.json`의 `inputs_sha256.script`에 기록되어 있어 잠금 무결성을 위해 코드는 수정하지 않았다. 이 보고서의 설명이 우선한다.
- **기존 실험에도 같은 재로딩 방식이 있다.** `exp/d08-full-model-compare`의 `eval_compare.py`가 `thresholds.csv`와 `scores_dev.csv.gz`, `test_scores`를 기본 파서로 읽는다.
  최종 임계값 204개 중 143개가 다르게 읽히지만(137개는 작게, 6개는 크게), 34개 모델의 3% 순위와 full28_noObfNew|D06 수치는 바뀌지 않는다.
  상세: `experiments/d08_threshold_precision_audit/REPORT.md`. 기존 파일은 수정하지 않았다.

## 6. Campaign별 성능
Test 684, 목표 3%, seed 09 / 10 (`stageB/campaign_recall.csv`):
| 캠페인 | n | 28개 | 27개 |
|---|---|---|---|
| canisterworm_2026-03 | 74 | 1.000 / 1.000 | 1.000 / 1.000 |
| debug-chalk-duckdb_2025-09 | 17 | 1.000 / 1.000 | 0.941 / 1.000 |
| mastra-easy-day-js_2026-06 | 119 | 0.924 / 0.966 | 0.941 / 0.941 |
| rspack-vant_2024-12 | 10 | 0.800 / 1.000 | 0.500 / 0.500 |
| individuals_case | 4 | 0.500 / 0.500 | 0.500 / 0.500 |
Macro(K=4): 28개 96.13%, 27개 85.29%.

Validation(G2g CV, 3%)에서 27개가 더 좋은 캠페인: axios(1) 0→1, pgserve(10) .40→.90/1.00, toptal(34) .68→.97.
더 나쁜 캠페인: skimmer 계열(27) .41/.44→.19/.30, nx(11) .27/.18→0, node-gyp-dll(9) .56/.11→0. Hidden-loader 계열(46)은 .28/.22 vs .22/.26으로 비슷하다.

## 7. JS 변경 유무별 Recall
JS 변경 = `largestChangedJsSha1`이 비어 있지 않음(악성 행만 정의됨). 목표 3%, 두 seed 평균:
| 구분 | n | 28개 | 27개 |
|---|---|---|---|
| Test JS 변경 | 111 | 94.59% | 87.84% |
| Test JS 변경 없음 | 113 (모두 mastra) | 96.90% | 99.12% |
| Test mastra 제외 105쌍 | 105 | 97.14% | 92.86% |
| Validation JS 변경 | 3,395 | 96.82% | 96.57% |
| Validation JS 변경 없음 | 104 | 58.17% | 73.08% |
27개는 JS 변경이 없는 쌍(package.json만 바뀐 경우)에서 높고, JS 변경이 있는 쌍에서 낮다.

## 8. Mastra와 rspack-vant 탐지 (Test, `stageB/mastra_rspack_pairs.csv`)
탐지 수, seed 09 / 10:
| 대상 | 목표 | 28개 | 27개 |
|---|---|---|---|
| mastra JS 변경 없음 113쌍 | 1% | 106 / 47 | 112 / 106 |
| | 3% | 107 / 112 | 112 / 112 |
| | 5% | 112 / 113 | 112 / 112 |
| mastra JS 변경 6쌍 | 1% | 0 / 1 | 0 / 0 |
| | 3% | 3 / 3 | 0 / 0 |
| | 5% | 3 / 3 | 0 / 0 |
| rspack-vant 10쌍 | 1% | 6 / 6 | 5 / 5 |
| | 3% | 8 / 10 | 5 / 5 |
| | 5% | 10 / 10 | 5 / 6 |
- 28개 모델의 1% mastra 탐지는 seed에 따라 106 ↔ 47로 크게 흔들린다. 27개는 106~112로 안정적이다.
- rspack-vant는 28개가 3~5%에서 8~10/10, 27개는 5~6/10에 머문다.

## 9. 정화(sanitisation)
- `stageA/dev_rows.csv`의 `P`(payload 키)에서 install-hook 명령 문자열 키(`nojs:` 80행)는 G2f/G2g fold 파일과 같은 규칙(`nojs:sha1:` + sha1 앞 16자)으로 바꿔 저장했다. 1:1 대응이라 payload 단위 집계는 같다.
  (정화 전후 지표는 `macro_payload_all` 한 셀이 합산 순서 때문에 1e-16 차이 나는 것 외에 같다.)
- 이 폴더에는 악성 코드 원문, IOC 문자열(URL 등), raw 파일이 없다.
- 참고: 기존 커밋 중 `results/fn_analysis/d06_fn_samples.csv`(main 및 d08 브랜치)와 `exp/d08-g2f-group-leakage`의 `evidence/EVIDENCE_SUMMARY.csv`·`code/build_preserve_minimal.py`에 install-hook 명령 문자열 또는 관련 패턴이 남아 있다. 이번 작업에서는 수정하지 않았다. **별도 검증 대상**으로 남긴다.

## 10. 산출물
`stageA/`: 학습 기록, 모델 4개, CV·최종 점수(`%.17g`), 임계값(JSON/CSV), 셀 배정, 잠금(`lock.json`). `stageB/`: 지표, 캠페인, Test 점수, mastra/rspack 쌍별 결과.
`legacy/`: **오류 진단 전용.** `pd.read_csv` 기본 파서로 다시 읽은(정밀도가 어긋난) 임계값·점수로 계산한 지표이며 PR #13 임계값 규칙을 위반한 값이므로 성능 결과로 인용하지 않는다. `guards/`: 최종 12모델 재실행 확인.
