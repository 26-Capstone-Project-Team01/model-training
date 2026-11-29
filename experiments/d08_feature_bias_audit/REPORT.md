# G2g 28·27개 모델의 Feature 결측치와 정상 데이터 편향 감사

작성 2026-11-29. 읽기 전용 분석이다. 모델·데이터셋·임계값·그룹 배정을 바꾸지 않았고 학습하지 않았다.
대상 모델: `experiments/d08_g2g_f28_f27`의 A(full28_noObfNew, 28개)와 B(no_interval27, 27개), seed 20261109/20261110, G2g 5-fold.
저장 점수·임계값을 재사용했다(CSV는 `float_precision="round_trip"`, 임계값은 `thresholds.json`). 코드 `code/analyze_missing_and_bias.py`, 결과 `results/`.
**JS 변경 없음 = `obfChangedFileCount == 0`**(악성 행에서 `largestChangedJsSha1` 빈 값과 3,395/104행 모두 일치).

## 0. 분석 대상과 실제 학습·평가 대상
| 범위 | 행 | 쓰임 |
|---|---|---|
| 분석 대상 전체(D08 Train + Test) | 6,028 | 결측치 집계 대상 |
| 개발 데이터에서 제외한 clipper 6쌍 | 6 | 학습·평가에 쓰이지 않음(결측 사유 `excluded_row`로 따로 표시) |
| 개발 Train(G2g CV) | 5,338 | seed마다 각 행이 한 번 Validation |
| └ D06 era(악성 928, benign 1,600, hard benign 239) | 2,767 | D06 조건 학습: fit 또는 calibration(정상만)에 쓰일 수 있는 유일한 행 |
| └ D08 신규 악성 | 2,571 | fit에 쓰이지 않음. CV Validation으로만 평가 |
| Test | 684 | 잠금 모델·임계값으로 1회 평가(개발 평가) |
정상은 전부 D06 era이므로 era 간 비교는 악성끼리만 가능하다.

## 1. Feature 결측치
### 1.1 집계 검증
- Feature 28개 × 집합 3개(개발 Train / Test / clipper)마다 원자료의 빈 칸 수와 사유별 분류 셀 수의 합이 모두 같다(`results/missing_reconciliation_by_feature.csv`, 84개 조합 전부 일치).
- 셀마다 사유는 정확히 하나다(셀 단위로 상호 배타적). **예상하지 못한 결측: 0셀.**
- **행 단위 집계는 상호 배타적이지 않다.** 한 행이 여러 Feature에서 서로 다른 사유를 가질 수 있다
  (예: JS 없는 패키지는 `...Change`가 `no_js_new`, `...ChangedCode`가 `no_js_package`로 같은 행이 두 사유에 잡힌다).
  그래서 상호 배타적인 행 집계는 **사유 조합**으로 따로 냈다(`results/missing_row_patterns_exclusive.csv`). 사유별 행 수(`missing_by_set_era_class.csv`)는 중복 집계다.

### 1.2 사유 정의 (추출기 규칙)
| 사유 | 의미 | 해당 Feature |
|---|---|---|
| structural_no_changed_js | 추가·수정 JS가 없어 `...ChangedCode` 계산 대상이 없음 | ChangedCode 7개 |
| structural_no_js_package / structural_no_js_new | 새 버전에 JS가 없어 `obfChangedFileCount` 외 난독화 값이 전부 빈 칸(같은 행을 ChangedCode·Change 쪽에서 각각 표시) | Change·ChangedCode 14개 |
| structural_no_js_old | 이전 버전에 JS가 없어 변화량(새−이전)을 계산할 수 없음 | Change 7개 |
| structural_metric_undefined | 식별자 없는 파일(MeanIdentLength)·빈 파일(WhitespaceRatio)만 있어 지표 정의 불가 | 2개 |
| structural_ref_unresolvable | 설치 훅의 패키지 내부 실행 대상 파일을 확인할 수 없음(X1 추출기 규칙상 None) | installHookRefFileChanged |
| extraction_failure | 쌍 단위 X1 추출 실패(`extract_status=error`) | X1 6개 |
| excluded_row | clipper 6쌍(개발 데이터 제외) | X1 6개 |

### 1.3 상호 배타적인 행 집계 (사유 조합)
| 사유 조합 | 개발 Train | Test |
|---|---|---|
| 변경 JS 없음 | 615 | 253 |
| JS 없는 패키지 | 153 | 44 |
| 이전 버전 JS 없음 | 195 | 8 |
| 지표 정의 불가 | 13 | 0 |
| 지표 정의 불가 + 변경 JS 없음 | 2 | 1 |
| 훅 대상 해석 불가 | 8 | 4 |
| 훅 대상 해석 불가 + 변경 JS 없음 | 2 | 1 |
| 훅 대상 해석 불가 + JS 없는 패키지 | 1 | 0 |
| **추출 실패 (hard benign)** | **2** | 0 |
| **결측이 있는 행 합계** | **991 / 5,338** | **311 / 684** |
(clipper 6쌍은 `excluded_row` 6행.) 집합·era·class별 표: `results/missing_row_patterns_exclusive.csv`.

### 1.4 class별 결측 행 비율과 편향 신호
| 집합 | era | class | 행 | 결측 행 비율 |
|---|---|---|---|---|
| 개발 Train | D06 | benign | 1,600 | 37.8% |
| 개발 Train | D06 | hard benign | 239 | 42.7% |
| 개발 Train | D06 | malicious | 928 | 6.5% |
| 개발 Train | D08 신규 | malicious | 2,571 | 8.8% |
| Test | D06 | benign | 400 | 41.8% |
| Test | D06 | hard benign | 60 | 40.0% |
| Test | D06 | malicious | 214 | 56.1% |
| Test | D08 신규 | malicious | 10 | 0% |
변경 JS 없는 비율: 개발 Train 정상 36.4%(669/1,839) vs 악성 3.0%(104/3,499); Test 정상 40.4%(186/460) vs 악성 50.4%(113/224, 전부 mastra).
학습 데이터에서는 "변경 JS 없음"이 정상 쪽에 몰려 있어, 모델이 이 결측을 정상 신호로 쓸 수 있다.

### 1.5 X1 결측 수치의 관계
- 처음 확인한 "X1 Feature당 8칸 비어 있음"(Train)은 clipper 6쌍(`excluded_row`) + 추출 실패 2쌍이다. 개발 Train 5,338쌍 안에서는 2쌍뿐이다.
- `installHookRefFileChanged`의 24칸 = clipper 6 + 추출 실패 2 + 구조적(훅 대상 해석 불가) Train 11 + Test 5.
- 즉 실제 추출 실패는 hard benign 2쌍이고, 나머지 X1 결측은 제외 행이거나 추출기 규칙에 따른 구조적 결측이다.

## 2. Hard benign X1 추출 실패 2쌍
| 쌍 | 원인 (`exp/d06-x1-extraction` `analysis/d06_x1_status.csv`) |
|---|---|
| nestjs-grpc 1.3.11→1.4.0 | packument 단계: 이전 버전 1.3.11이 registry 메타데이터에 없음 |
| @camstack/addon-decoder-ffmpeg 0.1.11→0.1.12 | packument 단계: 패키지가 registry 404 |
- hard benign은 raw 파일이 데이터 저장소에 없어 X1을 registry tarball로 추출했고, 두 쌍은 registry에서 삭제되어 받을 수 없었다. 나머지 Feature 22개는 정상 값이다(`results/hb_x1_failure_pairs_features.csv`).
- 배정(G2g, `results/hb_x1_failure_pairs_assignment_scores.csv`):
  - nestjs-grpc(fold 4): 두 seed 모두 fold 4 Validation, seed 20261109 fold 2·seed 20261110 fold 1·3 calibration, 나머지 fit. 최종: seed 20261110 calibration, seed 20261109 fit.
  - camstack(fold 0): 두 seed 모두 fold 0 Validation, 나머지 fold·최종은 fit.
- Validation·calibration 점수는 1e-7~3e-3이고, 두 모델·두 seed·1/3/5% 어디에서도 악성 판정이 없다.
- **주의:** 오탐이 없다는 것은 이 두 쌍이 학습에 영향을 주지 않았다는 증거가 아니다. 두 쌍은 여러 셀에서 X1이 NaN인 채 fit에 들어가 LightGBM의 결측 분기 방향 학습에 쓰였다. 그 영향은 제외·대체 비교(ablation) 없이는 측정되지 않았다.
- 삭제·대체는 하지 않았다.

## 3. 정상 데이터 편향: newDependencyCount=1, JS 변경 없음, installScriptAdded=0 (조건 C1)
### 3.1 해당 정상 데이터
| 집합 | benign | hard benign | 합계 | 같은 조건 악성 |
|---|---|---|---|---|
| Validation | 10 | 1 (@lumen5/beamcoder) | **11** | 6 (axios 1, mini-shai-hulud 5) |
| Test | 3 | 0 | **3** | 113 (전부 mastra) |
쌍 목록: `results/bias_C1_normal_pairs.csv`. 정상 2,299쌍 중 14쌍(0.6%)이다.

### 3.2 주요 결과: 오탐 수/해당 정상 수 (seed 20261109 / seed 20261110)
**Validation (n = 11)**
| 모델 | 1% | 3% | 5% |
|---|---|---|---|
| 28개 | 4/11 (36.4%) / 3/11 (27.3%) | 5/11 (45.5%) / 5/11 (45.5%) | 7/11 (63.6%) / 8/11 (72.7%) |
| 27개 | 6/11 (54.5%) / 3/11 (27.3%) | 9/11 (81.8%) / 9/11 (81.8%) | 9/11 (81.8%) / 9/11 (81.8%) |

**Test (n = 3)**
| 모델 | 1% | 3% | 5% |
|---|---|---|---|
| 28개 | 0/3 / 0/3 | 0/3 / 1/3 | 1/3 / 1/3 |
| 27개 | 2/3 / 2/3 | 2/3 / 2/3 | 2/3 / 2/3 |
비교: 같은 모델의 전체 정상 Validation FPR(3%, 두 seed 평균)은 28개 3.64%, 27개 2.75%.

**참고용 진단(합산):** Validation 11 + Test 3 = 14쌍. 27개 3%: 11/14 = **78.6%**(두 seed 동일, 95% Wilson CI [52.4%, 92.4%]).
이전 보고의 "약 79%"와 일치하는 집계다. 서로 다른 집합(CV OOF와 Test)을 합친 값이므로 주요 결과로 쓰지 않는다.

**해석 제한:** 14쌍(Validation 11, Test 3)은 특정 유형을 골라낸 작은 표본이다. 이 비율은 서비스 운영 FPR이 아니며, 전체 npm 업데이트에서의 오탐률로 해석하면 안 된다.
"이 유형의 정상은 목표 FPR보다 훨씬 높은 비율로 오탐될 수 있다"는 경고 신호로만 본다.

### 3.3 조건 차이 확인 (27개, 3%, Validation+Test 합산 참고값, seed 09/10)
| 조건 | 해당 정상 | 오탐 |
|---|---|---|
| C1 요청 조건(newDependencyCount=1) | 14 | 11 / 11 |
| C2 newDependencyCount≥1(C5 라우팅 규칙과 같음) | 20 | 14 / 13 |
| C3 C1 + scriptEntryAdded=0 | 12 | 10 / 10 |
| C4 newDependencyCount≥1, JS 변경 없음(설치 스크립트 조건 없음) | 24 | 17 / 16 |
79%에 맞는 것은 C1이다. 이전 분석의 정확한 조건 기록은 남아 있지 않다. 집합별·seed별 전체: `results/bias_flag_rates_by_seed.csv`.

### 3.4 Validation과 Test의 분포 차이, updateInterval
- 같은 조건 악성: Train 6쌍, Test 113쌍(mastra). 학습 데이터에는 이 유형의 악성이 거의 없다.
- updateInterval(일, 중앙값 [p10, p90], `results/bias_population_interval.csv`):
  - C1 정상: Validation 6.4 [0.0, 146], Test 0.7 [0.2, 6.0]
  - C1 밖 정상: Validation 9.9 [0.0, 218], Test 11.7 [0.1, 229]
  - mastra 악성: 5.0 [5.0, 116]
- Test의 C1 정상 3쌍은 간격이 짧아(0.1~7.4일) mastra와 겹친다. 28개 모델이 이 유형의 오탐이 적은 것은 `updateInterval`이 일부를 구분한다는 해석과 맞지만, 표본이 작아 확정할 수 없다.

## 4. 추가 정상 데이터 구성 계획
`DATA_PLAN.md`에 정리했다(서로 겹치지 않는 4개 그룹 A~D, 평가 전용, 수집하지 않음).
