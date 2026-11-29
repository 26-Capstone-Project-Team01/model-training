# 편향 검증용 정상 데이터 A~D 그룹 수집 절차 (초안, 실행 전)

작성 2026-11-29. 기준 문서: `experiments/d08_feature_bias_audit/DATA_PLAN.md`(그룹 정의·목표 수·평가 기준).
**평가 전용 데이터다.** 학습·calibration·임계값·모델 선택에 쓰지 않고, 기존 잠금 모델·임계값을 그대로 적용한다.
**특정 편향 검증용 표본이며 전체 npm 업데이트의 실제 FPR을 추정하는 대표 표본이 아니다.**
대규모 수집은 승인 전까지 하지 않는다.

## 1. 그룹 (서로 중복 없음, 수집 후 추출 Feature로 확정)
- 조건 1: `updateInterval ≥ 90일` (baseline 규칙으로 고른 old와 new의 publish 간격)
- 조건 2: `newDependencyCount = 1` 그리고 `obfChangedFileCount = 0` 그리고 `installScriptAdded = 0`
- A: 조건 1만, B: 조건 2만, C: 둘 다, D: 둘 다 아님. 목표/최소: A 200/150, B 200/100, C 100/50, D 200/150.

## 2. 재사용할 기존 코드 (데이터 저장소 `npm-malware-package-pairs`, main)
| 단계 | 재사용 코드 | 그대로 쓰는 것 | 이번에 바꿀 것 |
|---|---|---|---|
| 후보 패키지 | `derived/package_json_features/sample_benign_pairs.py` | registry 검색 쿼리 목록(`SEARCH_QUERIES`), 악성 저장소 패키지 제외 로직 | 고정 seed 새로 지정, 기존 benign·hard benign·holdout·excluded 패키지도 제외 |
| 조건별 쌍 탐색 | `derived/pairs/sample_hard_benign_pairs.py` | packument 조회, 종류(kind)별 "패키지당 최근 1쌍", 한 패키지는 한 종류에만, 종류별 목표 수에서 멈춤 | 종류를 A~D 1차 조건으로 정의(아래 3절). 기존 kind(install_script_added, bundle_growth)는 쓰지 않음 |
| baseline | `derived/pairs/baseline_rule.py`, `select_baselines.py` | release line·L1/L2 규칙, snapshot 빌드 제외, OSV MAL·archive 악성 버전 제외 | 없음(규칙 그대로). 쌍은 "new를 고르고 baseline 규칙으로 old 결정" |
| 악성 점검 | `derived/pairs/screen_benign_osv.py` | OSV `querybatch`로 old/new 모두 MAL-* 대조 | 입력 목록만 새 쌍으로 |
| Feature 추출 | depbee-analyzer `feature-extractor batch-manifest` + `derived/pairs/build_feature_files.py`; X1은 `code_context`(PR #17 코드) | 기본 extractor(package_json, obfuscation), X1 추출 방식(D06 X1과 같은 registry tarball 경로) | 출력 위치를 평가 전용 폴더로 분리 |
| 무결성·분할 점검 | `derived/pairs/verification/check_split_integrity.py` 등 | package 단위 겹침 검사 방식 | 대상: 기존 Train·Test·holdout·excluded 대비 신규 쌍 |
- 기존 수집 담당자의 스크립트를 수정하지 않고, 같은 함수를 import하는 새 스크립트(예: `derived/eval_sets/sample_bias_groups.py`)로 만든다. 기존 산출물은 건드리지 않는다.
- benign 원문(tarball 내용)은 저장소에 넣지 않는다(기존 benign과 같은 관례: 쌍 목록과 Feature만).

## 3. 단계별 절차
1. **후보 패키지 풀**: `SEARCH_QUERIES`로 인기 패키지 후보를 모으고 제외 목록(악성 archive, 기존 benign 2,000·hard benign 299, holdout, excluded, 같은 scope 상한)을 뺀다.
2. **1차 선별(메타데이터만, tarball 다운로드 없음)**: 패키지 packument에서 stable 버전마다 baseline 규칙으로 old를 정하고 다음을 계산한다.
   - 간격 = publish(new) − publish(old) → 조건 1 판정.
   - `dependencies` 차이로 newDependencyCount, `scripts`의 preinstall/install/postinstall 추가 여부 → 조건 2의 앞 두 항목.
   - 그룹 후보: A 후보(간격 ≥ 90일, 조건 2 메타 불충족), B·C 후보(조건 2 메타 충족, 간격으로 B/C), D 후보(간격 < 90일, 조건 2 메타 불충족).
   - 패키지당 그룹마다 최근 1쌍, 한 패키지는 한 그룹에만.
3. **2차 확정(tarball)**: 1차 후보만 old·new tarball을 받아(registry 무결성 확인, `tarfile filter="data"`, 정적 분석만) Feature를 추출하고 `obfChangedFileCount`로 JS 변경 여부를 확정한다. 그룹은 추출값으로 다시 판정한다(1차와 다르면 추출값을 따른다).
   - 기존 비율로 본 B·C의 2차 확정률은 약 14%·9%(1차 후보 101쌍 중 14, 23쌍 중 2). B 200쌍에 약 1,500쌍, C 100쌍에 약 1,100쌍의 tarball 확인이 필요할 것으로 추정.
4. **정상 여부 검증**: OSV MAL-* 대조(`screen_benign_osv.py`), GitHub Advisory 악성 기록 대조, 이후 버전 unpublish 여부, 기존 악성 계열 표지 정적 검사(G2g 감사에서 쓴 표지). 의심 쌍은 제외하고 사유·해시만 기록.
5. **겹침 검사**: package 단위로 기존 데이터와 겹치지 않는지, 기존 악성과 payload 해시·package 연결이 없는지(PR #13 `check_disjoint`).
6. **동결**: 쌍 목록·Feature·제외 목록·수집 시각·registry/OSV 조회 시각을 고정 commit으로 남긴다. 이후 평가는 이 동결본만 쓴다.

## 4. 점검이 필요한 차이
- 기존 benign 샘플러는 "publish 시각상 연속된 두 버전"을 고른 뒤 `select_baselines.py`로 baseline을 다시 정했다. 이번에는 처음부터 baseline 규칙으로 old를 정해야 조건 1(간격)이 실제 학습 Feature와 같은 정의가 된다.
- X1 추출은 학습 때와 같은 tarball 경로로 한다(서비스 경로와의 차이는 X1_PARITY_TEST_PLAN.md T3에서 별도 검증).
- 후보 풀이 인기 패키지 검색 결과에 치우친다(기존 benign과 같은 한계). 결과 해석에 명시한다.

## 5. 산출물 (예정)
쌍 목록(그룹, baseline 단계, 간격, 1차/2차 판정), Feature CSV, OSV 점검 결과, 제외 목록, 수집 manifest(조회 시각·commit), 평가 스크립트와 결과(그룹별 오탐률, Wilson CI, seed별).

## 6. 진행 순서
1. 이 절차 승인 → 2. 소규모 시험 수집(그룹당 10~20쌍)으로 1차 선별률·2차 확정률·소요 시간 측정 → 3. 목표 수 재조정 → 4. 본 수집 → 5. 동결 → 6. 평가.
