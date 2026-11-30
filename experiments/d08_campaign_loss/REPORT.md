# Calibration 규칙에 따른 공격 캠페인별 탐지 손실 분석 (Validation 전용)

작성 2026-11-30. 입력: `experiments/d08_seed10_stability/stageA`의 저장 점수와 `experiments/d08_calibration_rules/results/thresholds_rules.json`. 재학습·Test·임계값 확정은 없다.
코드 `code/analyze_campaign_loss.py`, 결과 `results/`. 사전 등록 기준(`d08_calibration_rules/PLAN.md` 5절)은 그대로이며, 이 분석은 Macro Campaign Recall을 후속 모델 선정의 추가 판단 지표로 쓰기 위한 참고 자료다.
가드(`results/guards.json`): 규칙별 TP·FP·Macro를 `metrics_by_seed.csv`와 정확히 재현, 캠페인 분해의 합 = Macro 변화, k-sweep이 규칙 결과를 재현.

## 1. 캠페인 구성 (Validation 악성 3,499쌍, Macro는 G2g 14개 캠페인, `individuals_case` 48쌍 제외)
| 캠페인 | n | fold | | 캠페인 | n | fold |
|---|---|---|---|---|---|---|
| axios_2026-03 | **1** | 3 | | toptal_2025-07 | 34 | 4 |
| solana-web3js_2024-12 | **1** | 3 | | weavedb_2026-05 | 34 | 4 |
| node-gyp-dll_2025-07 | 9 | 4 | | hidden-loader-family | 46 | 4 |
| pgserve-automagik-openwebconcept | 10 | 4 | | shai-hulud-original | 186 | 3 |
| nx-s1ngularity+nx | 11 | 4 | | npmoidc-family | 591 | 2 |
| injective_2026-07 | 12 | 4 | | sha1-hulud-second-coming | 795 | 1 |
| skimmer-family | 27 | 4 | | chaindrop_2026-08 | 1,694 | 0 |
- 캠페인 하나가 Macro의 1/14 = 7.1%p를 차지한다. **n = 1인 캠페인 2개가 14.3%p**를 좌우하고, 작은 캠페인 8개가 모두 fold 4에 있어 fold 4 임계값 하나가 Macro 대부분을 정한다.
- 탐지는 캠페인 안에서 강하게 묶여 있다(n > 1 캠페인 × seed 셀의 43%가 전부 탐지 또는 전부 미탐지). 예: A의 nx는 seed마다 11/11 또는 0~3/11, B의 weavedb·toptal은 33 또는 0. 그래서 캠페인 Recall은 seed에 따라 크게 뛰고 Macro의 seed 간 범위가 넓다(A-R0 49.5~77.6%).

## 2. A-R2의 Macro 하락 원인 (목표 3%, 63.2% → 52.2%, −11.0%p)
R2는 k를 11 → 6으로 줄여 fold 4 임계값을 약 4.9배(log10 +0.69) 올린다. Pooled Recall 손실은 약 31쌍(0.98%p)이지만, 그 손실이 작은 캠페인에 몰려 Macro가 크게 떨어진다.
| 캠페인 (n) | 평균 Recall R0 → R2 | Macro 기여 | 하락 중 비율 | 하락 seed |
|---|---|---|---|---|
| nx-s1ngularity (11) | 76.4% → 31.8% | −3.18%p | 29% | 7/10 |
| solana-web3js (1) | 50% → 10% | −2.86%p | 26% | 4/10 |
| node-gyp-dll (9) | 46.7% → 30.0% | −1.19%p | 11% | 8/10 |
| skimmer-family (27) | 43.3% → 29.3% | −1.01%p | 9% | 10/10 |
| pgserve (10) | 61.0% → 49.0% | −0.86%p | 8% | 4/10 |
| toptal (34) | 71.2% → 60.0% | −0.80%p | 7% | 8/10 |
| axios (1) | 20% → 10% | −0.71%p | 7% | 1/10 |
| 나머지 7개 | | −0.40%p | 4% | |
- 하락의 96%가 fold 3·4의 n ≤ 34 캠페인 7개에서 나온다. 그중 **n = 1 캠페인 2개(solana, axios)가 3.6%p(33%)**다. 탐지된 악성 쌍 수로 보면 가장 많이 잃는 것은 npmoidc(평균 10.7쌍)이지만 591쌍 중이라 Macro 영향은 −0.13%p다.
- 즉 A-R2의 Macro 하락은 "탐지 능력이 넓게 무너진 것"이라기보다 **fold 4·3에서 임계값 바로 아래로 내려간 작은 캠페인 몇 개(특히 nx 11쌍의 일괄 탈락과 단일 쌍 캠페인)** 때문이다.
- 비교: B-R2(54.3%, −7.7%p)는 solana(−2.1%p), weavedb(−2.1%p, 33/34 ↔ 0의 일괄 탈락), pgserve(−1.6%p)가 주원인이다.

## 3. 완전히 탐지하지 못하게 된 캠페인 (R0에서 1쌍 이상 탐지 → 규칙 적용 후 0, seed 수)
| 목표 | A-R1 | A-R2 | B-R1 | B-R2 |
|---|---|---|---|---|
| 3% | axios 1, nx 1, solana 1 | **nx 4**, solana 4, node-gyp 2, axios 1 | nx 1, weavedb 2 | weavedb 3, solana 3, injective 1, nx 1, toptal 1 |
| 1% | toptal 6, node-gyp 3, axios 1, nx 1 | toptal 7, node-gyp 3, weavedb 2, axios 1, nx 1 | (6개 캠페인 1~2) | axios 7, injective 4, toptal 3, 그 외 4개 |
| 5% | axios 2 | axios 5, solana 4 | weavedb 1 | nx 3, weavedb 3, toptal 1 |
- R0에서도 원래 못 잡는 캠페인: A는 injective(12쌍, 모든 seed 0), B는 node-gyp-dll(9쌍, 모든 seed 0). 이 두 캠페인은 규칙과 무관하게 모델 간 차이다.
- seed별 전체 표는 `results/campaign_by_seed.csv`, 요약은 `results/campaign_summary.csv`(평균·최솟값·최댓값·0인 seed 수).

## 4. 3% 목표에서 캠페인별 평균 Recall (10 seed)
| 캠페인 (n) | A-R0 | A-R1 | A-R2 | B-R0 | B-R1 | B-R2 |
|---|---|---|---|---|---|---|
| axios (1) | 20% | 10% | 10% | 100% | 100% | 100% |
| solana-web3js (1) | 50% | 40% | 10% | 50% | 50% | 20% |
| node-gyp-dll (9) | 46.7% | 46.7% | 30.0% | 0% | 0% | 0% |
| pgserve (10) | 61.0% | 61.0% | 49.0% | 97.0% | 97.0% | 75.0% |
| nx-s1ngularity (11) | 76.4% | 73.6% | 31.8% | 26.4% | 20.0% | 20.0% |
| injective (12) | 0% | 0% | 0% | 8.3% | 8.3% | 7.5% |
| skimmer-family (27) | 43.3% | 41.1% | 29.3% | 21.5% | 20.4% | 14.4% |
| toptal (34) | 71.2% | 71.2% | 60.0% | 88.2% | 88.2% | 77.9% |
| weavedb (34) | 96.8% | 96.8% | 96.2% | 58.2% | 38.8% | 29.1% |
| hidden-loader-family (46) | 25.7% | 25.2% | 22.6% | 23.0% | 22.4% | 21.7% |
| shai-hulud-original (186) | 100% | 100% | 100% | 100% | 100% | 100% |
| npmoidc-family (591) | 94.4% | 94.3% | 92.6% | 95.9% | 95.9% | 95.3% |
| sha1-hulud-second-coming (795) | 100% | 100% | 99.9% | 99.7% | 99.7% | 99.6% |
| chaindrop (1,694) | 99.9% | 99.9% | 99.8% | 99.9% | 99.9% | 99.8% |
| (individuals_case, 48, Macro 제외) | 63.1% | 63.1% | 57.1% | 51.0% | 50.2% | 44.6% |
1%·5%는 `results/campaign_summary.csv`. 큰 캠페인 5개는 규칙과 모델에 관계없이 92% 이상이다.

## 5. 실제 FPR이 비슷한 운영점에서 A와 B 비교 (기술 비교, 임계값 결정 아님)
같은 임계값 구성(k = 0~25)을 두 모델에 적용하고 10 seed 평균 실제 Validation FPR이 가장 가까운 k끼리 짝지었다(`results/matched_fpr_A_vs_B.csv`). Validation을 보고 짝지은 것이므로 운영점 선택에 쓰지 않는다.
| 평균 FPR (A / B) | A k / B k | Recall A / B | Macro(14) A / B | Macro(n>1, 12개) A / B | HB FPR A / B |
|---|---|---|---|---|---|
| 1.86% / 1.76% | 6 / 6 (둘 다 R2 3%) | 95.10% / 94.74% | 52.2% / 54.3% | 59.3% / 53.4% | 6.8% / 6.2% |
| 2.62% / 2.69% | 8 / 11 (B-R0 3%) | 95.68% / 95.55% | 59.4% / 62.0% | 65.1% / 59.9% | 8.9% / 8.1% |
| 2.96% / 2.95% | 9 / 13 | 95.83% / 95.79% | 59.7% / 64.5% | 65.5% / 62.7% | 9.5% / 8.6% |
| 3.31% / 3.30% | 10 / 18 | 96.02% / 96.29% | 61.4% / 68.2% | 67.5% / 67.0% | 10.5% / 9.6% |
| 3.57% / 3.57% | 11 (A-R0 3%) / 22 | 96.08% / 96.52% | 63.2% / 70.3% | 67.9% / 69.5% | 11.2% / 10.4% |
- **Recall(pooled)은 같은 실제 FPR에서 두 모델이 거의 같다**(차이 0.4%p 이내).
- 앞선 seed10·규칙 비교에서 "A의 Macro가 높다"고 본 것은 대부분 **A가 더 높은 실제 FPR에서 동작했기 때문**이다(같은 목표 3%에서 A 3.57%, B 2.69%). 실제 FPR을 맞추면 14개 캠페인 Macro는 B가 2~7%p 높다.
- 그러나 이 차이의 상당 부분은 **axios 1쌍**이다(B는 모든 운영점에서 탐지, A는 거의 미탐지, Macro 6.4~7.1%p 상당). n = 1 캠페인 2개를 빼면 FPR ≤ 3%에서는 A가 3~6%p 높고, 3.3% 이상에서는 비슷하다.
- 캠페인 성향이 다르다: A가 강함 node-gyp-dll·nx·skimmer·weavedb(안정적), B가 강함 axios·pgserve·toptal·injective(약간). 동일 FPR에서도 "어느 모델이 넓게 탐지하는가"는 캠페인 구성에 따라 뒤집힌다.
- HB FPR은 같은 전체 FPR에서 B가 약 0.6~1.0%p 낮다(B는 일반 benign 쪽 오탐 비중이 조금 더 크다).

## 6. 해석과 후속 모델 선정에 쓸 때의 주의
1. 현재 Macro(14)는 n = 1 캠페인 2개와 fold 4 하나의 임계값에 민감해, 모델·규칙 간 차이 수 %p는 우연 변동 범위다(seed 범위 20%p 이상). 단일 값으로 순위를 정하지 말 것.
2. 모델을 비교할 때는 같은 목표가 아니라 **같은 실제 FPR**(또는 같은 규칙에서 실제 FPR을 함께)으로 비교해야 한다. B의 동점 구조 때문에 같은 목표 k에서도 실제 FPR이 다르다.
3. 후속 선정 계획에서 Macro를 추가 지표로 쓸 때 사전에 고정할 후보(제안, 이번에 정하지 않음):
   Macro(14)와 Macro(n ≥ 5 캠페인)를 함께 보고, seed 범위와 "R0 대비 0이 되는 캠페인 수"를 같이 기록한다. Macro 단독 기준이 아니라 기존 기준(Recall 손실 ≤ 1%p, FPR ≤ 목표 ≥ 8/10)을 통과한 후보 사이의 보조 판단으로 쓴다.
4. 같은 Validation을 10 seed에 걸쳐 공유하므로 seed 수는 독립 반복이 아니다. 캠페인 수(14)와 작은 캠페인의 표본(1~34쌍)이 근본적인 한계다.
