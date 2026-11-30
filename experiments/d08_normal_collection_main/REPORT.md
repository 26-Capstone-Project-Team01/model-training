# 정상 데이터 A~D 본 수집 결과 (동결)

수집 2026-11-30T05:14:22Z ~ 06:44:35Z(90분), 사전 등록 계획 `PLAN.md`(commit `e9a4ffc`)의 코드·설정·풀을 그대로 사용했다(실행 후 세 파일 변경 없음).
**모델 점수·탐지 결과는 수집과 동결 전에 계산하지 않았다.** 패키지 코드·설치 스크립트는 실행하지 않았고 tarball은 저장하지 않았다.
동결: `results/FREEZE.json`(pairs.csv sha256 `5a8c8b9f073dbfaa681060c38de2a13a0d467952648b2a3756d3bff7d1d40ddd`). 이후 평가는 이 해시를 확인한다.

## 1. 확보 결과
| 그룹 | 목표 | 확보 | 2차 시도 | 확정률 | 그룹 변경(버림) | 제외 | 보류 | 오류 |
|---|---|---|---|---|---|---|---|---|
| A | 200 | **200** | 203 | 98.5% | 0 | 2 | 0 | 1 |
| B | 200 | **200** | 1,698 | 11.8% | 1,485 | 11 | 2 | 0 |
| C | 50 | **50** | 891 | 5.6% | 833 | 6 | 2 | 0 |
| D | 200 | **200** | 200 | 100% | 0 | 0 | 0 | 0 |
- 모든 그룹이 목표에 도달해 정상 종료(Pass 1: 4,327패키지 조사, Pass 2: 480패키지). 상한(2차 시도 9,000회, 10시간, 풀 23,425)에 걸리지 않았다.
- 그룹 변경 2,318건은 모두 B·C 시도가 JS 변경(obfChangedFileCount > 0)으로 D·A가 된 경우이며, 계획대로 A·D로 옮기지 않고 버렸다.
- 오류 1건: `@valibot/i18n`(A 시도) 소스 파일 5,000개 초과로 analyzer가 분석을 거부(학습 때와 같은 동작). 재시도하지 않았다.
- 전송 7.3 GB(HTTP 13,334회), 디스크에는 packument slice 캐시만 남는다(공개하지 않음).

## 2. 정상 여부 검증 (제외 19건, 보류 4건, 23패키지)
| 사유 | 건수 | 내용 |
|---|---|---|
| `added_dependency_malicious` | 15 | 새로 추가된 의존성이 D08 악성 쌍의 addedDependencies(14건) 또는 OSV·OpenSSF의 패키지 전체 악성 항목(1건, react-intl-next)과 일치 |
| `package_has_mal_history` | 3 | 패키지에 OSV/OpenSSF MAL 항목이 있음(해당 버전은 아님) |
| `npm_security_placeholder` | 2 | `x.y.z-security` 버전이 있는 패키지 |
| `loader_marker`(보류) | 4 | 변경 JS에서 "한 줄에서 공백·탭 100개 이상 뒤 코드" 표지. 로더 계열 고유 표지 5개는 0건 |
- 확보 650쌍 검증: MAL/OpenSSF 일치 0, GitHub 악성 advisory 0, 악성 의존성 0, 강한 표지 0, 설치 훅 표지 0, payload SHA-1 일치 0(제외 사유에도 0).
- 기록만 하는 항목(확보 쌍): 일반 취약점 GHSA 기록 16쌍, 약한 표지(eval·fromCharCode 등) 59쌍, deprecated 10쌍, 바뀐 설치 훅 2쌍(표지 없음).
- **한계(규칙은 변경하지 않음)**: `added_dependency_malicious` 15건 중 14건은 D08 악성 업데이트가 함께 추가한 일반 패키지(fs-extra 5, ws 4, hono, @scure/bip32, @hapi/boom, hookified, eventemitter3 각 1)와의 일치다. 이 규칙은 보수적이며, "악성 업데이트와 같은 의존성을 추가한 정상" 쌍(B 10, C 3, A 1)을 평가에서 뺀다. 이런 쌍은 모델이 오탐하기 쉬운 경우일 수 있어, B·C의 FPR이 다소 낮게 추정될 가능성이 있다.

## 3. Feature 검증
- 메타데이터 값(간격, newDependencyCount, installScriptAdded)과 추출값 일치: 2,991/2,991 시도(오류 1건 제외). 확보 쌍의 그룹을 추출 Feature로 다시 계산해 650/650 일치.
- 실행 전 동등성 검사(`validation/parity_*`): D08 Train 40쌍 × 35 Feature 일치.
- X1 추출 650/650 성공(L2 X1 단독 실패 0).
- 모델 A 입력 28개 중 결측: package.json 7개·obfChangedFileCount·X1은 결측 0. obf 비율(*Change 58쌍, *ChangedCode 380쌍)은 JS 파일이 없거나 바뀐 JS가 없을 때 비어 있는 구조적 결측(학습 데이터와 같은 정의). updateType: patch 431, minor 157, major 62.
- 그룹 조건 확인: B·C는 installScriptAdded = 0, obfChangedFileCount = 0, newDependencyCount = 1(250/250). A·C 간격 ≥ 90일, B·D < 90일.
| 그룹 | 간격 중앙값(일) | JS 변경 없음 비율 | installScriptPresent | X1 값 있는 쌍 | baseline L1 / L2 | new 공개 연도 범위 |
|---|---|---|---|---|---|---|
| A | 192.7 | 26.5% | 0.5% | 5 | 144 / 56 | 2012~2026 |
| B | 4.8 | 100% | 2.5% | 0 | 179 / 21 | 2012~2026 |
| C | 204.1 | 100% | 6.0% | 0 | 39 / 11 | 2013~2026 |
| D | 4.0 | 38.5% | 0.5% | 2 | 175 / 25 | 2011~2026 |
- 모든 new 버전은 2026-10-31 이전 공개(최대 2026-10-29). 패키지 중복 0, D08 패키지와 겹침 0, scope당 최대 3쌍.

## 4. 시험 수집 53쌍과의 관계
시험 쌍을 그대로 넣지 않았다. 확정 절차로 다시 처리한 결과 시험 쌍 7개가 다시 시도되었고 그중 6쌍이 확보되었다(모두 5절 검증 통과).

## 5. 한계
- 풀은 npm 검색 상위 인기 패키지 모집단이며, A~D는 실제 업데이트 분포를 대표하지 않는 목적 표본이다(B·C는 편향 조건을 일부러 모은 것).
- 정적 검사는 알려진 계열 표지와 advisory 대조일 뿐이다. 보류 4쌍은 수동 판정하지 않고 제외했다.
- 2절의 보수적 의존성 규칙이 B·C에서 어려운 정상 쌍 일부를 빼는 방향으로 작용할 수 있다.

## 6. 파일
`results/pairs.csv`(확보 650쌍: 키, 그룹, 공개 시각, 무결성 방식, 29 + X1 6 Feature, 검증 기록), `results/excluded_held.csv`, `results/attempts_all.csv`(2,992 시도, 해시·분류만),
`results/summary.json`, `results/collect_stats.json`, `results/FREEZE.json`, `code/summarize_collection.py`.
