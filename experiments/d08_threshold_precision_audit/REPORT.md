# exp/d08-full-model-compare 임계값 정밀도 문제 검증

작성 2026-11-29. 기존 브랜치·파일은 수정하지 않았다. 신규 학습 없음, Test로 임계값을 정하거나 설정을 바꾸지 않음.
대상: `exp/d08-full-model-compare` `937e45a`의 stage A(`lock.json` sha256 `1c7897da…`)와 stage B. 코드: `code/verify_threshold_precision.py`(검증·재계산), `code/analyze_impact.py`(전후 비교·순위). 결과: `results/`. 재현: `README.md`.

## 1. 원인 (이전 설명 정정)
- stage A가 쓴 `thresholds.csv`, `scores_dev.csv.gz`, stage B의 `test_scores.csv.gz` 텍스트는 **정확한 값**이다(pandas `to_csv`가 최단 왕복 표현으로 씀).
  `float()`이나 `read_csv(float_precision="round_trip")`로 읽으면 204개 최종 임계값이 모두 `lock.json`과 같다.
- 손실은 **읽을 때** 생긴다. stage B(`eval_compare.py` 77행, 85행, 138행)가 `pd.read_csv` 기본 C 파서로 읽는데, 이 파서는 정확히 반올림하지 않아 수 ulp 어긋난다.
  기본 파서로 읽으면 값이 바뀌는 비율: 임계값 1,224개 중 849개, CV 점수 519,384개 중 213,999개, Test 점수 46,512개 중 1,459개.
- 같은 브랜치의 `d08_g2g_f28_f27`에 처음 기록한 "CSV 16자리 저장" 설명은 이 감사로 원인이 틀렸음이 확인되어 정정했다(해결 방식과 G5 가드는 유효: 재로딩을 정확하게 하므로).

## 2. 정밀도 손실 임계값 (최종 204개 중 143개, `results/final_thresholds_lost_precision.csv`)
- 목표별: 1% 34개, 3% 50개, 5% 59개. seed별: 20261109 65개, 20261110 78개. 34개 모델 전부 1개 이상(모델별 1~6개, 표는 아래).
- 방향: 137개는 정확한 값보다 작게(최대 3,059 ulp), 6개는 1 ulp 크게 읽혔다.
- stage B 상황(기본 파서 점수 + 기본 파서 임계값)의 calibration FP: 최종 셀 147개에서 기록보다 많음(+1: 131, +2: 4, +3: 1, +5: 1). 그중 10개는 임계값이 아니라 점수 쪽 파싱 차이 때문이다.
- CV 임계값 1,020개 중 706개가 어긋나고 676개 셀에서 calibration FP가 늘었다(최대 +3).
- 정확히 읽으면 CV·최종 1,224개 셀 전부 기록된 calibration FP를 재현한다.

| 모델 | 손실 수 | 모델 | 손실 수 | 모델 | 손실 수 |
|---|---|---|---|---|---|
| B3\|D06 | 6 | full28_noObfNew\|M2-r | 5 | full35\|M4 | 6 |
| B3\|D08 | 4 | full28_noObfNew\|M4 | 5 | full35_lr\|D06 | 3 |
| C5\|D06 | 1 | full28_x3_d\|D06 | 5 | full35_lr\|D08 | 4 |
| C5\|D08 | 1 | full28_x3_d\|D08 | 4 | full35_mlp\|D06 | 5 |
| C5\|M2-r | 2 | full29\|D06 | 6 | full35_mlp\|D08 | 3 |
| C5\|M4 | 1 | full29\|D08 | 4 | full35_x3_d\|D06 | 6 |
| base7_x1\|D06 | 3 | full35\|D06 | 6 | full35_x3_d\|D08 | 6 |
| base7_x1\|D08 | 3 | full35\|D08 | 5 | gs24\|D06 / D08 / M2-r / M4 | 6 / 5 / 4 / 5 |
| full28_noObfNew\|D06 | 4 | full35\|M2-r | 6 | no_interval28\|D06 / D08 / M2-r / M4 | 4 / 3 / 4 / 3 |
| full28_noObfNew\|D08 | 5 | | | | |

## 3. stage B가 실제로 쓴 임계값
기본 파서로 읽은 `thresholds.csv`(CV는 fold별, Test는 final)와 기본 파서로 읽은 저장 점수를 `score >= threshold`로 비교했다.
같은 방식으로 다시 계산하면 stage B `metrics_by_seed.csv`의 408행(Validation·Test684 × 34모델 × seed 2 × 목표 3개)이 TP·FP·HB FP까지 모두 같다.

## 4. 재계산 방법
- Validation(34개 모델): 저장 CV 점수와 CV 임계값을 정확히 읽어 재계산.
- Test(34개 모델): 저장 Test 점수를 정확히 읽고 `lock.json`의 최종 임계값 적용.
- 교차 확인: LightGBM 24개 + C5 4개 + B3|D06(잠금 가중치 1/0/0 prob, = full35|D06) 29개를 저장 모델로 다시 추론했다.
  최종 calibration 점수는 48/48 비트 일치. Test 점수는 저장값과 최대 1.1e-16(C5 순위값은 최대 0.0054) 차이가 있으나 **탐지 판정은 모든 모델·seed·목표에서 같았다(0건 차이)**.
  Test 점수의 미세 차이는 stage B 실행 때 계산과 현재 환경 계산의 차이로 보이며 원인은 확인하지 못했다.
- **검증 범위의 한계:** 34개 중 **29개**(LightGBM 24 + C5 4 + B3|D06)는 저장 모델로 재추론까지 검증했다.
  나머지 **5개**(full35_lr|D06, full35_lr|D08, full35_mlp|D06, full35_mlp|D08, 이를 쓰는 B3|D08)는 LR/MLP 모델 파일(pickle)이 보존되지 않아
  **저장 점수만으로** 검증했다(정확히 읽어 재계산). 이 5개는 저장 점수 자체가 모델에서 재현되는지 확인할 수 없다.

## 5. 수정 전후 비교 (`results/before_after_by_seed.csv`, `before_after_mean.csv`)
- seed 단위로 결과가 바뀐 셀: Test 1%·3% 0개, 5% 3개 / Validation 1% 4개, 3% 2개, 5% 6개 (전체 408셀 중 15개).
- 변화 폭: FP 0~−2, TP 0~−2(Validation base7_x1|D08 1%에서만 −2). 두 seed 평균 최대 변화 Test FPR 0.22%p, Validation Recall 0.03%p·FPR 0.11%p·HB FPR 0.21%p·Macro 0.01%p.
- 3%에서 바뀐 셀: Validation C5|D06 seed 10(FP 46→44), gs24|D06 seed 10(FP 65→63). Test는 없음.
- 경계 정상 쌍이 calibration에 있으므로 FP가 늘어난 것은 대부분 calibration 셀이고, Validation·Test 판정에는 거의 전달되지 않았다.
  (같은 문제가 `d08_g2g_f28_f27`의 27개 모델에서 크게 나타난 것은 정상 쌍 다수가 경계와 같은 점수였기 때문이다.)

## 6. 목표 FPR 3% 순위
선정 기준이 기존 기록에 남아 있지 않아 네 기준(두 seed 평균)으로 확인했다.
| 기준 | Validation 순위 변화 | Test 순위 변화 | full28_noObfNew\|D06 (전→후) |
|---|---|---|---|
| Recall | 0개 모델 | 0개 | Validation 6→6, Test 2→2 |
| Recall (평균 FPR ≤ 3%인 모델만) | 0 | 0 | 두 세트 모두 평균 FPR > 3%라 전후 모두 제외 |
| HB FPR 낮은 순 | 0 | 0 | Validation 25→25, Test 12→12 |
| Macro Campaign Recall | 0 | 0 | Validation 11→11, Test 3→3 |
- 상위 5개 목록도 모든 기준에서 같다. 1%도 순위 변화 없음. 5%에서는 "FPR ≤ 목표" 기준에서 6개 모델 순위가 바뀐다(base7_x1|D06 Test FPR 5.22→5.00%, gs24|M4 Validation 5.003→4.948%가 기준을 넘나듦).
- full28_noObfNew|D06의 값은 모든 목표에서 전후 동일: 3% Test Recall 95.76%, FPR 3.26%, HB 7.50%, Macro 96.13%; Validation 97.03%, 3.48%, 11.92%, 71.94%.

## 7. 판단
- 이 정밀도 문제는 기존 34개 모델 비교의 3% 성능 순위와 full28_noObfNew|D06의 수치를 바꾸지 않는다. 이 오류 때문에 후보 선정 근거가 무효가 되지는 않는다.
- 단, 원래 선정 기준이 기록되지 않아 "선정 기준이 그대로 성립한다"는 판단은 위 네 기준에 대한 것이다. full28_noObfNew|D06은 3%에서 실제 FPR이 목표를 넘는다(Test 3.26%, Validation 3.48%; 이는 수정 전후 같음).
- LR/MLP 계열 5개 모델은 저장 점수 기준으로만 확인됐다.

## 8. 추가 점검: `read_csv` 기본 파서로 점수·임계값을 읽는 코드 (수정하지 않음)
| 위치 | 읽는 값 | 판정에 쓰임 | 영향 가능성 |
|---|---|---|---|
| `exp/d08-full-model-compare` `experiments/d08_full_compare/eval_compare.py` 77·81행(`thresholds.csv`, `scores_dev.csv.gz`, C5 순위용 final calibration 점수) | 임계값·점수 | 예(`score >= thr`) | 이 감사 대상. 3% 순위·후보 영향 없음, 15/408셀에서 FP 0~−2 |
| 같은 브랜치 `run_compare.py` 재현 가드(G2f 60-run·최종 12모델 점수 비교) | 점수 | 아니오(동일성 비교) | 낮음: 같은 텍스트를 같은 파서로 읽어 비교 |
| `exp/d08-g2f-group-leakage` `code/evaluate_g2f.py` 14행 | `scores.csv`, `thresholds.csv` | 예 | G2f 60-run: 임계값 120개 중 75개가 다르게 읽히나 Validation 120셀 모두 TP/FP 변화 없음(이번에 읽기 전용으로 확인) |
| 같은 브랜치 `code/evaluate_m1m4.py` 10행 | `scores.csv`, `thresholds.csv` | 예 | M1–M4 40-run: `scores.csv`가 보존되지 않아 확인 불가 |
| 같은 브랜치 `code/matched_fpr_diagnostic.py` 10·12행 | 점수, calibration 임계값 | 예 | 낮음: 진단용 임계값을 같은 방식으로 읽은 점수에서 다시 계산(자기 일관). calibration(pre-set) 행만 영향 가능 |
| `exp/d08-g2g-recovery` `d08_g2g_f28_f27/code/run_f28_f27.py` 128·129행(G3 가드) | 점수 | 아니오(동일성 비교) | 낮음: 같은 파서로 읽은 두 값의 비교. 평가 경로는 `round_trip`/JSON 사용 |
| main `scripts/recompute_e10_fpr_matched.py` 45·46행 (D06 시기) | 쌍별 예측 점수 | 예(roc_curve 임계값을 같은 점수에서 계산) | 낮음: 임계값을 같은 방식으로 읽은 점수에서 계산 |
- 문제 없음: PR #13 snapshot(`round_trip`), main `scripts/analyze_d06_false_negatives.py`(`round_trip`), `d06_feature_comparison_18/verify_bundle.py`(csv 모듈, 문자열),
  `exp/d08-g2f-final-test` `final_test_eval.py`(JSON 임계값 + 메모리 점수), `d08_g2g_f28_f27` 평가 경로(`round_trip`/JSON),
  DepBee 제품 코드(임계값을 `manifest.json`에서 읽음, `read_csv` 사용 없음).
- 다른 D06 시기 실험 브랜치(exp/d06-*)에도 점수 CSV를 기본 파서로 읽는 코드가 많다(`read_csv` 호출 약 900개 중 점수·임계값 관련 후보). 이번에는 주요 D08 경로만 확인했다.

## 9. 후속 검토 대상 (이번에 수정하지 않음)
1. 8절의 위치 중 판정에 쓰이는 코드(`eval_compare.py`, `evaluate_g2f.py`, `evaluate_m1m4.py`)에 `float_precision="round_trip"` 적용 여부.
2. 기존 파일의 민감 정보 문제(별도 처리 예정).
