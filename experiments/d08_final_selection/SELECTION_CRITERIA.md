# 최종 모델 선정 기준 (후속 기준)

작성 2026-11-30. 결정: 사용자(프로젝트 팀).

## 0. 이 기준의 성격
- **이 문서는 사전 등록 기준이 아니다.** seed10 안정성(`d08_seed10_stability`), FPR 초과 분석(`d08_fpr_overshoot`), Calibration 규칙 비교(`d08_calibration_rules`), 캠페인별 손실 분석(`d08_campaign_loss`) 등 **지금까지의 개발 평가(Validation, 반복 사용한 Test 포함)를 본 뒤에 정한 후속 기준**이다. 따라서 이 기준으로 고른 결과는 같은 데이터에 대해 낙관적일 수 있다.
- 기존 사전 등록 기준은 수정하지 않는다. 특히 `d08_calibration_rules/PLAN.md` 5절의 "기술적 후보" 판정(목표 3%에서 R0 대비 평균 Recall 손실 ≤ 1%p, 실제 FPR ≤ 3%인 seed ≥ 8/10)과 그 결과(`results/criteria.csv`)는 그대로 둔다. 이 문서의 기준은 그 다음 단계인 최종 모델 선정에만 적용한다.
- 이번 검증을 마지막 핵심 모델링 실험으로 본다. 치명적 문제가 발견되지 않는 한 추가 Feature 개발이나 새로운 모델 학습·실험 없이 아래 후보 중에서 최종 모델을 확정한다.

## 1. 운영 제약과 우선순위
- **운영 제약(우선 적용): 실제 FPR ≤ 3%.** 평균 FPR만이 아니라 seed별 최대 FPR과 3% 이하를 만족하는 seed 수(10개 중)를 함께 확인한다. 제약은 최적화 대상이 아니라 후보가 넘지 말아야 할 범위다.
- 제약을 만족하는 범위에서 다음을 핵심 선정 지표로 본다.
  1. **Recall**: 전체 악성 업데이트 탐지율(pooled).
  2. **Macro Campaign Recall**: 다양한 공격 유형(G2g 14개 캠페인)에 대한 탐지 능력.
  3. **Stability**: calibration seed 변화에 따른 안정성(seed별 최저값과 표준편차).

## 2. 최종 비교 후보 (추가 정상 데이터 평가까지 유지)
**A-R2(28개-R2), B-R0, B-R1, B-R2(27개-R0·R1·R2)** 네 조합. 모두 목표 3% 설정이다.
- A-R0·A-R1은 Validation 실제 FPR이 3%를 넘어(평균 3.57%·3.31%, 3% 이하 seed 0/10·2/10) 운영 제약을 충족하지 못해 후보에서 뺀다.
- 사전 등록 기준의 기술적 후보 여부(A-R2, B-R0·R1·R2)와 이 네 후보는 일치한다. B-R0는 3% 이하 seed가 9/10(최대 3.05%)으로 경계에 있으므로 정상 A~D 평가에서 제약을 다시 확인한다.

## 3. 비교 시 반드시 보고할 항목 (seed 10개 기준)
- 전체 Recall: 평균, **seed별 최저값**, **표준편차**.
- Macro Campaign Recall: 평균, 최저값, 표준편차. Macro(14)와 n = 1 캠페인 2개(axios, solana-web3js)를 뺀 값을 함께 본다(단일 쌍 캠페인이 Macro를 크게 좌우함).
- **캠페인별 Recall**(14개 + individuals_case), 각 캠페인의 표본 수와 fold.
- **완전히 놓치는 공격 유형**: 모든 seed에서 0인 캠페인, 1개 이상 seed에서 0인 캠페인과 그 seed 수.
- 실제 FPR(전체·benign·hard benign): 평균·최댓값, 제약 이하 seed 수. 모델 비교는 같은 목표 k가 아니라 실제 FPR을 함께 놓고 해석한다(B는 동점 때문에 같은 목표에서 실제 FPR이 낮다).
- 정상 A~D(본 수집) 그룹별 실제 FPR(평가 전용, 점수는 수집 완료 후에만 계산).

## 4. 확정 순서
1. **추가 정상 데이터 평가 전에** 최종 FPR 허용 수준과 Calibration 규칙을 확정해 문서로 고정한다. FPR 허용 수준은 실제 FPR ≤ 3%로 정했다(2026-11-30). 남은 결정은 네 후보 중 규칙·모델 조합을 정상 데이터 평가 뒤 어떤 순서로 고를지(1절 지표의 판단 규칙)다.
2. 정상 A~D 본 수집 완료 → 네 후보의 정상 A~D 그룹별 실제 FPR 평가(평균·최대·3% 이하 seed 수).
3. 1~3절 기준으로 최종 모델 선택 → 최종 모델 460쌍 calibration 임계값 → Test 1회(이미 반복 사용한 개발 평가라는 한계 명시).

## 5. 현재까지의 Validation 요약 (목표 3%, 10 seed)
`code/candidate_table.py`가 저장된 결과(`d08_calibration_rules`, `d08_campaign_loss`)만 읽어 만든 표다(학습·Test 없음). 원자료 `results/candidates_3pct.csv`, `results/candidates_3pct_by_campaign.csv`.
| 후보 | 실제 FPR 평균 / 최대 / ≤3% seed | HB FPR 평균 / 최대 | Recall 평균 / 최저 / SD | Macro(14) 평균 / 최저 / SD | Macro(n>1, 12개) 평균 / 최저 / SD |
|---|---|---|---|---|---|
| A-R2 | 1.86 / 2.45% / 10 | 6.8 / 8.8% | 95.10 / 94.48 / 0.40 | 52.2 / 45.5 / 7.0 | 59.3 / 53.1 / 7.0 |
| B-R0 | 2.69 / 3.05% / **9** | 8.1 / 8.8% | 95.55 / 94.00 / 0.73 | 62.0 / 46.0 / 8.7 | 59.9 / 45.4 / 8.3 |
| B-R1 | 2.51 / 2.83% / 10 | 7.9 / 8.8% | 95.31 / 94.00 / 0.64 | 60.1 / 46.0 / 6.8 | 57.6 / 45.4 / 7.0 |
| B-R2 | 1.76 / 2.61% / 10 | 6.2 / 8.4% | 94.74 / 93.68 / 0.63 | 54.3 / 40.7 / 7.8 | 53.4 / 39.2 / 8.7 |

완전히 놓치는 캠페인(10 seed 중 0인 seed 수):
| 후보 | 모든 seed에서 0 | 일부 seed에서 0 |
|---|---|---|
| A-R2 | injective(12쌍) | axios 9, solana-web3js 9, nx 4, node-gyp-dll 2 |
| B-R0 | node-gyp-dll(9쌍) | nx 7, solana-web3js 5, weavedb 4, toptal 1 |
| B-R1 | node-gyp-dll | nx 8, weavedb 6, solana-web3js 5, toptal 1 |
| B-R2 | node-gyp-dll | nx 8, solana-web3js 8, weavedb 7, toptal 2, injective 1 |

캠페인별 평균 Recall(작은 캠페인, 큰 캠페인 5개는 네 후보 모두 92% 이상):
| 캠페인 (n) | A-R2 | B-R0 | B-R1 | B-R2 |
|---|---|---|---|---|
| axios (1) | 10% | 100% | 100% | 100% |
| solana-web3js (1) | 10% | 50% | 50% | 20% |
| node-gyp-dll (9) | 30.0% | 0% | 0% | 0% |
| pgserve (10) | 49.0% | 97.0% | 97.0% | 75.0% |
| nx-s1ngularity (11) | 31.8% | 26.4% | 20.0% | 20.0% |
| injective (12) | 0% | 8.3% | 8.3% | 7.5% |
| skimmer-family (27) | 29.3% | 21.5% | 20.4% | 14.4% |
| toptal (34) | 60.0% | 88.2% | 88.2% | 77.9% |
| weavedb (34) | 96.2% | 58.2% | 38.8% | 29.1% |
| hidden-loader-family (46) | 22.6% | 23.0% | 22.4% | 21.7% |
| individuals_case (48, Macro 제외) | 57.1% | 51.0% | 50.2% | 44.6% |

- 해석상 주의: Macro(14) 차이의 상당 부분은 n = 1 캠페인 2개다. A-R2는 Recall SD가 가장 작고(0.40) Macro(n>1) 최저값이 가장 높으며, B-R0·R1은 Recall 평균과 Macro(14)가 높다. 캠페인 성향이 서로 달라(A: node-gyp-dll·nx·skimmer·weavedb, B: axios·pgserve·toptal) 단일 지표로 우열을 정하지 않는다.
- 같은 Validation을 10 seed가 공유하므로 seed 수는 독립 반복이 아니다.
