# 최종 모델: D08 G2g 27개 Feature LightGBM, B-R0@5% (calibration seed 20261109)

작성 2026-11-30. 사용자가 확정한 선정 기준(`../d08_final_selection/SELECTION_CRITERIA.md` 개정 3a)과 추천(`../d08_final_selection/RECOMMENDATION.md`)에 따라 사용자가 선택했다.
**추가 학습 없음**(저장된 최종 모델 그대로), **임계값은 저장된 정확한 값**, 새로운 모델링 실험 없음. 서비스 코드 수정과 main merge는 하지 않았다.

## 1. 확정 내용 (`bundle/`)
| 항목 | 값 |
|---|---|
| 모델 파일 | `bundle/model.txt` = `d08_seed10_stability/stageA/models/B_no_interval27__seed20261109.txt`, sha256 `63602caa…695eda57`(stage A lock과 일치), LightGBM 4.7.0, 200 trees |
| 학습 조건 | D08 Train(clipper 6 제외), G2g, D06 era fit 행, PR #13 파라미터(seed 20261109, deterministic), 정상 전용 calibration 25%(seed 20261109) |
| 임계값 | **0.04010378031560165**(hex `0x1.4887b91cd8e7ap-5`), 규칙 R0(k = floor(460 × 0.05) = 23), 목표 FPR 5%, final calibration 정상 460쌍. 판정 `score >= 임계값`. 저장된 `thresholds.json` 값과 비트 단위 일치 |
| Feature | 27개(순서는 `manifest.json`의 `feature_names`): package.json 6(updateInterval 제외), 난독화 15(*New 7개 제외), X1 6 |
| 데이터 타입 | bool 6개(installScriptPresent, installScriptAdded, scriptEntryAdded, newDependencyAdded, installHookArgsChanged, installHookRefFileChanged)는 1/0. updateType은 범주형 [major, minor, patch](코드 = 위치, 그 밖의 값은 범위 밖). 나머지는 실수 |
| 결측 | 난독화 비율 14개(*Change, *ChangedCode: 바뀐 JS가 없으면 구조적으로 비어 있음)와 X1 6개는 NaN 허용(LightGBM use_missing, zero_as_missing = false). 나머지 7개는 결측 불가 |
| 서비스 형식 | `manifest.json`은 DepBee 모델 manifest(schema_version 1) 형식. `feature_schema`는 `depbee-features-v2`(제안: v1 + X1 6개) |
세부 Feature 표는 `bundle/bundle_meta.json`.

## 2. 검증
- `test/guards.json`: 번들 모델 = lock, 임계값 = 저장값(비트), Train/Test 분리(PR #13 check_disjoint), Test 점수 = seed10 stage B 저장 점수(비트), 혼동행렬·Macro = 저장 결과.
- `bundle_verification.json`: DepBee 서비스의 `LightGBMPredictor`(읽기 전용 import)로 번들을 읽어 manifest 가드를 통과하고, analyzer 형식 Feature로 계산한 점수가 Test 684행과 정상 A~D 650쌍 모두에서 평가 점수와 비트 단위로 같다(판정도 같음).

## 3. Test 결과 (D08 Test-684)
**주의: D08 Test는 이전 D08 실험들에서 반복 사용한 개발 평가다.** 독립적인 최종 성능 추정이 아니며, 이 결과로 모델이나 임계값을 바꾸지 않았다.
| 지표 | 값 |
|---|---|
| Recall | **93.30%**(209/224) |
| 실제 FPR(전체 정상) | **2.61%**(12/460), benign 2.25%(9/400), hard benign 5.00%(3/60) |
| Precision | 94.57% |
| Macro Campaign Recall | **84.56%**(K = 4 캠페인) |
| PR-AUC / ROC-AUC | 0.9568 / 0.9635 |
| JS 변경 악성 / JS 변경 없는 악성 Recall | 87.39%(97/111) / 99.12%(112/113) |

캠페인별 Recall(`test/test_campaign_recall.csv`, Wilson 95%):
| 캠페인 | n | 탐지 | Recall | 95% 구간 |
|---|---|---|---|---|
| canisterworm_2026-03 | 74 | 74 | 100% | 95.1–100% |
| mastra-easy-day-js_2026-06 | 119 | 112 | 94.1% | 88.4–97.1% |
| debug-chalk-duckdb_2025-09 | 17 | 16 | 94.1% | 73.0–99.0% |
| rspack-vant_2024-12 | 10 | 5 | **50.0%** | 23.7–76.3% |
| individuals_case(Macro 제외) | 4 | 2 | 50.0% | 15.0–85.0% |

Test 결과의 맥락(같은 stage B 저장 결과, 10 seed):
- 같은 설정(B, 5%)의 10 seed 범위: Recall 93.30~94.20%, FPR 1.96~3.91%, Macro 84.56~88.53%. **seed 20261109는 Test에서 Recall이 가장 낮은 seed(동률)이고 Macro가 가장 낮다.** seed는 Test를 보기 전에 기본값으로 정했다.
- 모델 A(28개)의 5% 설정은 Test에서 Recall 97.50%, Macro 99.22%로 더 높다(FPR·HB FPR은 더 높음). JS 변경 공격(rspack-vant, mastra)에서 A가 넓게 탐지하는 기존 관찰과 같다. Test는 반복 사용한 개발 평가이고 선정은 사전에 정한 Validation 기준으로 했으므로 선택을 바꾸지 않지만, **JS 변경 공격에 대한 B의 약점**으로 기록한다.

## 4. 개발 평가(Validation, 10 seed CV) 요약
B-R0@5%: Recall 96.29%(최저 95.97, SD 0.22), Macro(14) 68.2%(최저 60.6), 실제 FPR 평균 3.30%(최대 3.64%), HB FPR 9.6%. 모든 seed에서 놓친 캠페인: node-gyp-dll(9쌍). 일부 seed에서 놓친 캠페인: nx 4/10, solana-web3js 5/10. 세부는 `../d08_final_selection/results/candidates*.csv`.

## 5. 주요 한계
1. **C1 정상 업데이트의 높은 오탐**: "의존성 1개 추가 + JS 변경 없음 + 설치 스크립트 추가 없음" 정상 업데이트를 이 모델은 크게 오탐한다. 정상 A~D 평가(최종 모델 10 seed)에서 B 그룹(간격 < 90일) 87.7%, C 그룹(≥ 90일) 64.8%, 합계 83.1%다. Validation C1 11쌍(87%)과 일치한다. updateInterval이 없어 간격으로 구분하지 못하며, 같은 패턴의 공격(코드 변경 없이 의존성 하나를 추가하는 axios 캠페인 등) 탐지와 맞바꾼 결과다. 서비스에서 이런 업데이트는 높은 비율로 경고된다.
2. **FPR 수치의 해석**: 정상 A~D는 편향 확인용 목적 표본이며 실제 npm 업데이트 분포를 대표하지 않는다. 그룹 비율로 가중한 FPR 2.89%는 인기 패키지 검색 풀(버전이 많은 패키지에 가중)의 메타데이터로 추정한 대략적인 값이며, **실제 서비스 FPR로 주장하지 않는다.** 실제 운영 FPR은 서비스 대상 패키지·업데이트 분포에 따라 달라지고 이번 평가에서 측정되지 않았다. 참고 수치는 Validation 실제 FPR 3.30%(10 seed 평균), Test 2.61%(반복 사용한 개발 평가)다.
3. JS 변경 공격에 약함: Test rspack-vant 50%, JS 변경 악성 Recall 87.4%(변경 없음 99.1%). Validation에서도 skimmer 29%, hidden-loader 25%, node-gyp-dll 0%.
4. Hard benign FPR이 일반 benign보다 높다(Validation 9.6%, Test 5.0%).
5. 선정 기준은 개발 평가를 본 뒤 정한 후속 기준이고 Test는 반복 사용했으므로, 모든 성능 수치는 낙관적일 수 있다.
6. 정상 A~D 수집에서 악성 쌍과 같은 의존성을 추가한 정상 14쌍이 제외되어 C1 오탐률이 낮게 추정되었을 수 있다.

## 6. 서비스 연동 검토
`INTEGRATION.md` 참고(변경 필요 사항과 X1 추출 경로 일치 여부).
