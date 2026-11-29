# X1 Feature 학습 경로 ↔ DepBee 서비스 경로 일치 검증 계획 (초안, 실행 전)

작성 2026-11-29. 대상: depbee-analyzer PR #17(`feat/x1-code-context`, head `d56738c`, Draft)의 `code_context` 추출기.
28·27개 모델은 X1 6개(installHookNewProgramCount, installHookArgsChanged, installHookRefFileChanged, installHookNewExternalExecCount,
addedProcExecCallCount, addedNetworkCallCount)를 같은 정의로 쓰므로, 이 검증은 최종 모델 선정과 독립적으로 미리 할 수 있다.

## 1. 현재 확인된 사실
| 항목 | 학습 경로 | DepBee 서비스 경로 |
|---|---|---|
| 추출기 코드 | D06: analyzer `d56738c`(= PR #17 head), D08: `e45cb4d`; `code_context.py` blob `a160139d` 동일 | analyzer `917ba90` 고정, `code_context` 없음(PR #17 미병합) |
| 추출기 선택 | `CodeContextExtractor` 직접 호출 | `resolve_extractors(None)` = 기본 목록만. `code_context`는 선택 목록(OPTIONAL_EXTRACTOR_REGISTRY) |
| package.json 출처 | 압축 해제한 tarball(정상, registry 무결성 확인) 또는 데이터 저장소 archive(악성)의 `package.json` 파일 | registry packument의 버전 manifest(`versions[v]`)로 snapshot 생성, 소스 파일은 tarball 해제본 |
| 소스 파일 | 같은 tarball·archive 해제본 | 같은 방식으로 tarball 해제(`registry.unpack`), 로컬 모드는 로컬 archive |
| publish 시각 | X1은 쓰지 않음(고정값으로 전달) | packument `time` |
| 추출 실패 | 쌍 단위 `status=error`, X1 6개 NaN으로 두고 모델 점수 계산(예: registry에서 삭제된 HB 2쌍) | 추출 오류 시 변경 결과 `status: failed`, 점수 없음 |
| 쌍 내부 결측 | 추출기 규칙상 None → NaN(예: installHookRefFileChanged 해석 불가) | 같은 추출기면 동일해야 함(검증 대상) |
| 모델 manifest | — | 현재 D04-E00, 29개 Feature, X1 없음 |
알려진 출처 차이 사례: D08 추출 일치 검증에서 hard benign `midi` 1쌍의 기본 Feature 3값이 registry 메타데이터와 tarball `package.json`의 `scripts` 차이로 달랐다.

## 2. 검증 항목
### T1. 코드 동일성
- PR #17 head, `e45cb4d`, DepBee가 앞으로 고정할 analyzer commit의 `code_context.py`·의존 모듈(`package_json.INSTALL_SCRIPT_KEYS` 등) blob 해시 비교.
- 기준: 모두 같거나, 다르면 diff를 검토해 X1 값에 영향이 없음을 T3로 확인.

### T2. 학습 경로 재현(오프라인)
- 저장된 학습 X1 값(`features_x1x3d_d08.csv`, D06 X1 결과)과 같은 입력으로 PR #17 추출기를 다시 실행해 6개 값이 셀 단위로 같은지 확인.
- 표본: 정상(benign·HB)은 registry tarball로, 악성은 archive로. 전체 또는 층화 표본(캠페인·class·설치 훅 유무별 최소 각 20쌍, HB 전체 299쌍).

### T3. 서비스 경로 재현 — package.json 출처 차이 (핵심)
- 정상 쌍(registry에 아직 있는 버전)에 대해 같은 analyzer commit으로 두 번 추출:
  (a) 학습 방식: tarball `package.json` + tarball 소스, (b) 서비스 방식: packument manifest + tarball 소스(DepBee `_RegistrySource` 경로 그대로).
- 비교: X1 6개, 그리고 같은 manifest를 쓰는 기본 Feature(installScriptPresent/Added, scriptEntryAdded, newDependency*)도 함께.
- 사전 차이 탐지: 두 출처의 `scripts`(preinstall/install/postinstall/prepare), `dependencies`, `bin`, `main` 필드를 정규화해 먼저 비교하고, 차이 있는 쌍을 따로 집계.
- 기준: 값 불일치율과 불일치 쌍의 모델 점수 변화(잠금 28·27개 모델 × seed 2, 1/3/5% 판정 변화 수). 판정이 바뀌는 쌍이 있으면 연동 전 결정 필요.
- 악성 archive 쌍은 registry에서 대부분 삭제되어 서비스 경로를 재현할 수 없다 → 범위 밖으로 명시.

### T4. 추출 실패와 결측 처리 정책
- 실패 유형별 동작 비교: registry 404·버전 없음(HB 2쌍 유형), tarball 무결성 실패, 압축 해제 상한 초과, 셸 토큰화 실패(A 유형 None), 소스 수집 실패(C 유형 None), 훅 대상 해석 불가(RefFileChanged None).
- 쌍 단위 실패: 학습은 NaN으로 점수를 냈고 서비스는 `failed`로 점수를 내지 않는다. 다음 중 하나를 정해 문서화:
  P1 서비스도 X1만 NaN으로 두고 점수 계산(학습과 같음), P2 `failed`(검토 필요)로 표시하고 점수 미산출, P3 점수는 내되 "X1 결측" 경고 표시.
  판단 근거로 HB 2쌍처럼 X1 전체 NaN인 경우의 점수 분포(저장 점수로 이미 확인 가능)와, 기본 Feature만 있을 때 모델이 어떻게 판정하는지 측정.
- 쌍 내부 None: 서비스 결과의 None이 모델 입력에서 NaN으로 전달되는지(manifest `nullable_features`에 X1 6개 포함 여부) 확인.

### T5. 계약·성능
- 모델 manifest에 28개(또는 27개) Feature 순서·`boolean_features`·`nullable_features` 반영 시 DepBee 입력 검증 통과 여부(현재 manifest는 D04-E00 29개).
- `code_context` 추가에 따른 추출 시간·메모리(한 변경당), 시간 예산 초과 비율.

## 3. 진행 순서(제안, 모델 교체 없음)
1. PR #17 리뷰(T1) → analyzer main 반영 여부 결정.
2. 오프라인 하네스 작성: analyzer를 직접 불러 (a)/(b) 두 방식으로 X1을 뽑는 검증 스크립트(DepBee 코드 변경 없이 그 `_RegistrySource` 동작을 재현). 정적 분석만, 패키지 코드 실행 금지.
3. T2·T3 실행(네트워크: registry 조회·tarball 다운로드 필요) → 불일치 보고서.
4. T4 정책 결정 후 DepBee에 `code_context` 선택 실행 옵션과 결측 처리 구현(별도 PR).
5. 최종 모델 선정 후 manifest 교체(T5).

## 4. 결측 처리: P3 우선 검토 (2026-11-29 결정 반영)
P3 = 점수는 내되 "X1 결측" 경고를 표시. 실패를 세 수준으로 나눠 다룬다.

| 수준 | 학습 경로에서의 예 | 현재 서비스 동작 | P3 적용 시 |
|---|---|---|---|
| L1 X1 Feature 일부 None(설계된 결측) | installHookRefFileChanged 해석 불가 11+5쌍, 셸 토큰화 실패, 소스 수집 상한 | 추출기 규칙상 None → 모델 NaN(같은 추출기라면 학습과 동일; T2·T3로 확인) | 점수 계산, 해당 Feature만 결측 표시(경고 수준 낮음) |
| L2 X1 추출기만 실패(쌍 단위, 다른 Feature는 정상) | 학습: X1을 별도 실행해 HB 2쌍이 `status=error`, 6개 NaN으로 점수 계산 | analyzer `build_row`는 추출기별 예외 처리가 없어 `code_context`가 예외를 내면 **행 전체가 실패** → DepBee `failed`, 점수 없음 | 기본 추출기와 `code_context`를 분리 실행(또는 예외를 X1 결측으로 변환)해 X1 6개를 NaN으로 두고 점수 계산 + "X1 결측" 경고. 학습 때 HB 2쌍 처리와 같아짐 |
| L3 패키지 분석 전체 실패 | 해당 없음(학습 데이터는 이미 수집된 쌍) | packument·tarball 조회·무결성·압축 해제 실패 → `failed`, 점수 없음 | **P3 대상 아님.** 기존처럼 분석 실패로 표시(점수를 내지 않음) |
- 학습의 HB 2쌍 실패 원인(registry에서 버전·패키지 삭제)은 서비스에서는 기본 Feature도 만들 수 없으므로 L3가 된다. L2는 서비스에서 "패키지는 받았지만 X1 추출 코드만 실패"한 경우로 한정된다.
- P3 검증 항목:
  - L2를 인위적으로 만든 하네스 실행(예: `code_context`만 예외를 내도록 주입)에서 점수가 X1 6개 NaN 입력과 같은지, 경고가 결과·보고서에 남는지.
  - X1 6개 NaN일 때의 판정 분포: 저장된 학습 결과(HB 2쌍, 1e-7~3e-3, 미탐지)는 정상 2건뿐이므로, 정상·악성 표본 각각에서 X1을 NaN으로 바꿔 잠금 모델 점수가 얼마나 바뀌는지 오프라인으로 측정(모델 재학습 없음). 악성 점수가 크게 떨어지면 P3의 "점수 + 경고"가 미탐을 숨길 수 있으므로 경고 문구·임계 처리 기준을 함께 정한다.
  - L1과 L2를 결과 형식에서 구분(예: Feature별 결측 목록 vs 추출기 실패 사유).

## 5. 우선순위 (2026-11-29)
1. T3(package.json 출처 차이와 X1·기본 Feature 값 일치) — 가장 먼저.
2. T2(학습 값 재현), T1(코드 동일성).
3. T4 중 P3 관련 항목(L1/L2/L3 구분, X1 NaN 점수 영향).
4. 서비스 코드 수정·PR #17(depbee-analyzer) 병합은 이 결과를 본 뒤 결정. 지금은 하지 않는다.
