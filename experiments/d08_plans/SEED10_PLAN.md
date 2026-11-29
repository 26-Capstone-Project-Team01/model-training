# 10 Calibration seed 안정성 검증 계획 (사전 등록 초안, 실행 전)

작성 2026-11-29. 대상: `experiments/d08_g2g_f28_f27`의 모델 A(full28_noObfNew, 28개)와 모델 B(no_interval27, 27개), D06 학습 조건.
이 문서는 실행 전에 조건·지표·판단 기준을 고정하기 위한 것이다. 실행 결과를 보고 조건을 바꾸지 않는다.

## 1. 고정 조건 (기존과 동일)
| 항목 | 값 |
|---|---|
| 데이터 | D08 Train − clipper 6 = 5,338쌍, Test 684쌍(개발 평가) |
| 그룹·Fold | G2g(`d08_g2g_recovery/mappings/merge_G2g.json`), fold는 `folds/fold_assignment.csv`와 같아야 함(가드) |
| 학습 | D06 조건(각 셀 fit 중 D06 행), PR #13 LightGBM 파라미터(LightGBM `seed`=20261109 고정, deterministic), 200 rounds, 가중치 없음 |
| Calibration | 정상 전용 25%. CV: rng seed = cal_seed + fold, 최종: rng seed = cal_seed |
| 임계값 | PR #13 `calibrate` ML, 목표 FPR 1·3·5%, `score >= threshold`. 저장은 JSON, CSV 재로딩은 `float_precision="round_trip"` |
| 환경 | Python 3.13.18, numpy 2.5.3, pandas 3.0.6, lightgbm 4.7.0, scikit-learn 1.9.1 |
- **seed가 바꾸는 것은 calibration 정상 배정(따라서 fit 행)뿐이다.** LightGBM 자체 seed는 고정이므로, 이 실험은 "calibration·fit 배정 변동"에 대한 안정성을 본다.

## 2. Seed
기존 2개 + 신규 8개 = 10개: `20261109, 20261110` (기존), `20261111, 20261112, 20261113, 20261114, 20261115, 20261116, 20261117, 20261118` (신규).
목록은 실행 전에 이 문서로 고정한다.

## 3. 실험 횟수
| 구분 | 수 |
|---|---|
| CV 모델 | 10 seed × 5 fold × 2 모델 = 100 |
| 최종 모델 | 10 seed × 2 모델 = 20 |
| 임계값 | 10 seed × (5 fold + 최종 1) × 2 모델 × 3 목표 = 360 |
| Test 평가 | 최종 모델 20개 × 3 목표, 각 1회 |
| 재현 가드 학습(기존 2 seed 비교용) | 본 실행에 포함(별도 학습 없음) |
예상 소요: 기존 2 seed 실행(가드 포함)이 약 23초였으므로 10 seed는 수 분 이내.

## 4. 재현 가드 (모두 통과해야 잠금·평가)
- G1~G5: `d08_g2g_f28_f27`과 같음(준비 함수, G2g fold, G2f fold에서 모델 A CV 점수 = 기존 stage A, 최종 모델 A = 기존 stage A, 임계값 재로딩이 calibration FP 재현).
- **G6: 기존 2 seed(20261109·20261110) 결과가 `d08_g2g_f28_f27/stageA`와 같음** — 모델 파일 4개 바이트 일치, CV·최종 임계값(JSON) 값 일치, CV·최종 점수 비트 일치, 셀 배정 일치.
- G7: 신규 8 seed의 calibration이 정상만 포함하고 component가 fit과 겹치지 않음(셀마다).

## 5. 지표 (seed별 계산 후 요약)
- Validation(G2g CV OOF)과 Test 684 각각, 목표 1·3·5%, 모델 A·B:
  Recall, 실제 FPR(전체 정상), benign FPR, HB FPR, Macro Campaign Recall(K=14 / Test K=4), Payload Macro, PR-AUC, ROC-AUC, Precision.
- 요약: 평균, 표준편차, 최솟값, 최댓값, 중앙값.
- **목표 충족 seed 수**: 실제 FPR ≤ 목표인 seed 수(Validation, Test 각각). 보조로 HB FPR ≤ 목표의 3배인 seed 수.
- A vs B 짝비교: seed마다 차이(B − A)의 평균·범위, 같은 방향인 seed 수, 같은 쌍에서 판정이 갈린 수(McNemar, seed별).
- 공격별: Test 캠페인(mastra-easy-day-js 119 [JS 변경 없음 113 / 있음 6], rspack-vant 10, canisterworm 74, debug-chalk-duckdb 17, individuals 4)별 Recall의 seed 분포,
  Validation 14개 캠페인별 Recall의 seed 분포, JS 변경 유무별 Recall.
- C1 편향(newDependencyCount=1, JS 변경 없음, installScriptAdded=0): Validation 11쌍·Test 3쌍 오탐 수의 seed별 값과 분포. 합산은 참고값.
- 기존 두 seed의 결과가 10 seed 분포의 어디에 놓이는지(순위).

## 6. 판단 기준 (사전 등록)
- 안정성: 각 지표의 10 seed 범위와 표준편차를 보고한다. 기존 두 seed 결과만으로 내린 결론(3% Test에서 28개 Recall 우위, 27개 FPR·HB 우위)이 10 seed 중 몇 개에서 같은 방향인지로 판단한다
  (예: 8/10 이상 같은 방향이면 "일관됨", 그 미만이면 "seed 의존").
- 목표 FPR 준수: 실제 FPR이 목표를 넘는 seed 비율을 그대로 보고하고, calibration 표본(최종 460쌍) 크기에서 기대되는 변동과 함께 해석한다.
- Test는 이미 여러 번 본 개발 평가다. seed 선택·모델 선택을 Test로 하지 않는다.

## 7. 저장할 산출물 (예: `experiments/d08_g2g_seed10/`)
| 경로 | 내용 |
|---|---|
| `code/run_seed10.py`, `code/eval_seed10.py` | `d08_g2g_f28_f27` 코드 재사용(함수 import), seed 목록 인자화 |
| `stageA/lock.json`, `lock.sha256`, `thresholds.json`, `thresholds.csv` | 잠금, 정확한 임계값 |
| `stageA/models/` | 최종 모델 20개(A·B × 10 seed) |
| `stageA/scores_dev.csv.gz`, `cell_assignment.csv.gz`, `final_calibration_assignment.csv`, `training_log.csv` | 점수(%.17g), 배정(결정적 gzip), 학습 기록 |
| `stageB/metrics_by_seed.csv`, `metrics_summary.csv`, `campaign_recall_by_seed.csv`, `c1_bias_by_seed.csv`, `paired_a_vs_b.csv`, `test_scores.csv.gz` | 평가 결과 |
| `guards/` | G1~G7 결과 |
| `REPORT.md`, `README.md`, `run_seed10.sh`, `MANIFEST.sha256` | 보고서, 재현 방법 |
CV 모델 100개는 저장하지 않고(점수·임계값만 저장) 해시만 training_log에 남긴다. 용량을 줄이기 위함이며 같은 코드·seed로 재생성 가능하다.
dev_rows류 파일은 `P` 열의 install-hook 키를 sha1 태그로 정화해 저장한다.

## 8. 실행 순서
1. 이 문서를 GitHub에 먼저 보존(사전 등록).
2. stage A 실행(Test 미접근) → G1~G7 통과 확인 → 잠금.
3. stage B(Validation 지표, Test 1회) → 요약.
4. 재실행 바이트 일치 확인 → 보고서 → 승인 후 commit.
