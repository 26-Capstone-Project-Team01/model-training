# Calibration 규칙 R0·R1·R2 비교 실험 계획 (사전 등록, 실행 전)

작성 2026-11-30. 근거: `experiments/d08_fpr_overshoot/REPORT.md`(현재 규칙의 기대 FPR이 목표보다 높음).
이 문서는 실행 전에 규칙·지표·판단 기준을 고정한다. 결과를 보고 규칙 정의나 기준을 바꾸지 않는다.

## 1. 범위
- 모델: A(full28_noObfNew, 28개), B(no_interval27, 27개). 모델 재학습 없음.
- 데이터: `experiments/d08_seed10_stability/stageA`의 저장 점수(`scores_dev.csv`), G2g fold, calibration seed 10개(20261109~20261118) 그대로.
- 평가: G2g CV의 Validation만. 각 셀(seed × fold)의 calibration 정상 점수로 임계값을 정하고 같은 셀의 Validation으로 평가한 뒤 seed마다 5개 fold를 합산한다.
- **Test는 평가하지 않는다.** 최종 모델(460쌍 calibration) 임계값도 이번에는 만들지 않는다.
- 기존 10 Seed 결과 파일은 읽기만 하고 바꾸지 않는다.
- 목표 FPR: 1%, 3%, 5%.

## 2. 규칙 정의 (n = 셀의 calibration 정상 수, CV에서는 368, t = 목표 FPR)
공통: calibration 정상 점수를 내림차순 s(1) ≥ s(2) ≥ … 로 두고, 선택한 k에 대해 임계값 = nextafter(s(k+1), +∞), 판정 `score >= 임계값`(PR #13 `calibrate`와 같은 방식).
경계 s(k+1)과 같은 점수(동점)는 음성이다. k ≥ n이면 임계값 = −∞(모두 양성), 이번 범위에서는 발생하지 않는다.
| 규칙 | k | n=368일 때 k (1% / 3% / 5%) | 의도 |
|---|---|---|---|
| R0 (현재) | floor(n·t) | 3 / 11 / 18 | PR #13 그대로 |
| R1 (기대값 보정) | max(floor(t·(n+1)) − 1, 0) | 2 / 10 / 17 | 기대 FPR (k+1)/(n+1) ≤ t |
| R2 (90% 보장) | 0 ≤ k ≤ floor(n·t) 중 BetaCDF(t; k+1, n−k) ≥ 0.9인 가장 큰 k. 없으면 k = 0 | 0 / 6 / 12 | P(실제 FPR ≤ t) ≥ 0.9 |
- R0 구현은 저장된 `thresholds.json`의 CV 임계값을 비트 단위로 재현해야 한다(가드).
- 임계값은 JSON(정확한 값)으로 저장하고, CSV를 읽을 때는 `float_precision="round_trip"`을 쓴다. 재로딩한 임계값이 calibration FP 수를 재현하는지 확인한다.

## 3. R2의 확률적 보장과 가정
- 가정: (1) calibration 정상과 앞으로 평가할 정상이 같은 분포에서 독립적으로 뽑혔다(교환 가능). (2) 점수가 연속이다(동점 없음).
- 이 가정에서 임계값이 s(k+1) 바로 위일 때 실제 FPR(새 정상이 걸릴 확률)은 calibration 표본에 따라 Beta(k+1, n−k)를 따른다. 따라서 P(실제 FPR ≤ t) = BetaCDF(t; k+1, n−k).
- 동점이 있으면 동점은 음성이므로 실제 FPR은 연속인 경우보다 작거나 같다. 따라서 보장은 보수적으로 유지된다.
- 보장이 다루지 않는 것:
  - 패키지·component 단위 상관
  - hard benign 비율의 차이
  - calibration과 운영 환경의 분포 차이(시점, 패키지 모집단)
  - 여러 seed·fold·목표를 동시에 볼 때의 다중성
  - 0.9는 calibration 표본을 다시 뽑는다고 할 때의 확률이며, 특정 Validation 합산값이 목표 이하일 확률이 아니다.
- 이번 결과의 "목표 이하 seed 수"는 이 보장을 검증하는 통계 검정이 아니라 기술적 확인이다. 10개 seed는 같은 데이터를 공유하므로 서로 독립이 아니다.

## 4. 지표 (seed별, 규칙 × 모델 × 목표)
- Validation 합산: Recall, 실제 FPR, benign FPR, HB FPR, Macro Campaign Recall(G2g 14개 캠페인), PR-AUC는 규칙과 무관하므로 생략.
- C1 정상(newDependencyCount=1, JS 변경 없음, installScriptAdded=0, Validation 11쌍) 오탐 수.
- 요약: 10 seed 평균·표준편차·최솟값·최댓값.
- 목표 FPR 이하 seed 수, Recall ≥ 90%이면서 FPR ≤ 목표인 seed 수.
- R0 대비 Recall 변화(seed별 차이의 평균·범위).
- 셀 단위: 규칙의 기대 FPR, 경계 동점 수.

## 5. 기술적 후보 선정 기준 (통계적 보장 아님)
- 목표 3%에서, 규칙 R이 다음 두 조건을 모두 만족하면 "기술적 후보"로 표시한다.
  1. R0 대비 10 seed 평균 Recall 손실 ≤ 1%p
  2. 실제 FPR ≤ 3%인 seed ≥ 8/10
- 모델 A·B 각각 판정한다. 1%·5%는 같은 방식으로 보고만 한다(판정 기준 아님).
- 이 판정은 다음 단계(최종 모델 임계값 규칙 결정) 검토용이며, Test 평가나 모델 선정을 대신하지 않는다.

## 6. 산출물 (`experiments/d08_calibration_rules/`)
`code/compare_rules.py`, `results/thresholds_rules.json`, `results/cells.csv`, `results/metrics_by_seed.csv`, `results/summary.csv`, `results/criteria.csv`,
`results/c1_by_seed.csv`, `results/guards.json`, `REPORT.md`, `README.md`, `run.sh`, `MANIFEST.sha256`.
