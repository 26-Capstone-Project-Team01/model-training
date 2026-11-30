# DepBee 서비스 연동 검토 (코드 수정 전 검토만)

검토 대상: depbee `main` `1136e03`(로컬 checkout, 수정 없음), depbee-analyzer `917ba90`(서비스 pin), `d56738c`(PR #17 `feat/x1-code-context`, Draft).
**서비스 코드 수정과 main merge는 하지 않았다.** 아래는 승인 후 필요한 변경 목록이다.

## 1. 이미 호환되는 부분 (검증함)
- 모델 형식: LightGBM native text, DepBee `LightGBMPredictor`가 번들(`bundle/manifest.json`, `model.txt`)을 그대로 읽고 모든 manifest 가드(모델 해시, Feature 이름·순서, 범주 순서, 임계값 범위)를 통과한다.
- 인코딩·판정: 서비스의 인코딩(bool → 1/0, None → NaN, updateType → 범주 위치, numpy 단일 행, `num_threads=1`)과 판정 `score >= threshold`가 평가와 같다. Test 684행과 정상 A~D 650쌍에서 점수가 비트 단위로 같다(`bundle_verification.json`).
- 학습에 없는 Feature(updateInterval, *New 7개)는 서비스 encode가 "extras are dropped"로 무시한다.
- package.json Feature: 서비스는 packument manifest를 쓰며, 학습 benign·hard benign(registry 행)도 같은 경로였다. 악성 행은 archive tarball의 package.json을 썼다(아래 3절).
- 임계값 0.04010378031560165는 JSON에 정확히 저장되고 Python `json`으로 같은 double로 읽힌다(manifest 검증 0 < t < 1 통과).

## 2. 서비스에 필요한 변경 (승인 후)
| # | 변경 | 이유 |
|---|---|---|
| 1 | depbee-analyzer pin을 X1(code_context)이 있는 커밋으로 변경 | 현재 pin `917ba90`에는 code_context가 없다. 학습 X1은 `d56738c`(PR #17, Draft, 미병합)로 추출했다. PR #17을 analyzer main에 병합하고 그 커밋으로 pin하는 것을 권장한다(병합 시 code_context·package_json·obfuscation 코드가 `d56738c`와 같은지 해시로 확인) |
| 2 | 서비스 backend에서 code_context extractor 실행 | `resolve_extractors(None)`은 기본 registry(package_json, obfuscation)만 실행한다. code_context는 `OPTIONAL_EXTRACTOR_REGISTRY`라 이름으로 지정해야 한다(예: `resolve_extractors(["package_json", "obfuscation", "code_context"])`). 없으면 encode가 "Analyzer output lacks model features"로 실패한다 |
| 3 | `FEATURE_SCHEMA`를 `depbee-features-v2`로 변경 | pipeline이 analyzer artifact와 모델 manifest의 feature_schema 일치를 요구한다. v2 = v1(29개) + X1 6개. Feature cache 키에 schema가 들어가므로 기존 cache는 자연히 무효화된다 |
| 4 | X1 결측 정책 P3 반영 | 번들 manifest는 X1 6개를 nullable로 둔다(학습에도 X1 결측 8~19행). X1만 실패한 경우(L2) None으로 두고 점수 + 경고, 전체 추출 실패(L3)는 기존 `failed` 처리(`d08_plans/X1_PARITY_TEST_PLAN.md`). 서비스 backend가 code_context 예외를 전체 실패로 만들지 않도록 분리가 필요하다 |
| 5 | 번들 모델 교체 | `src/depbee/assets/model/`의 D04-E00(threshold 0.5, "검증되지 않은 기본값")을 이 번들로 교체하고 bundled SHA256·문서(대시보드 모델 설명 포함)를 갱신 |
| 6 | 모델 설명 문구 | 5절 한계(C1 정상 업데이트 오탐, FPR 해석 한계, JS 변경 공격 약점)를 사용자 문서·대시보드에 반영. 경고 설명(explain)에서 newDependency 계열이 상위 기여일 때 C1 패턴임을 알 수 있게 하는 것을 권장 |
| 7 | 회귀 시험 | 이 디렉터리의 `bundle_verification.json`과 같은 비교(Test 684·A~D 650 점수 비트 일치)를 서비스 쪽 시험으로 추가 |

## 3. X1 추출 경로 일치 여부 (`x1_path_parity/`)
- 학습 X1: snapshot의 package_json = tarball의 package.json(`extract_x1.py`). 서비스: `_RegistrySource`가 `build_snapshot`을 쓰므로 package_json = **packument manifest**, source는 같은 tarball.
- 정상 A~D 650쌍에서 두 경로로 X1을 다시 계산한 결과 **650/650 모두 6개 값이 같다**. 학습 경로 재계산값은 저장된 X1과도 650/650 같다.
- 그러나 package.json 내용은 15쌍에서 달랐다(packument가 정규화·보강): 비설치 스크립트 문자열 차이 12쌍, packument에만 있는 `start` 2쌍, `gypfile` 패키지의 암묵적 `install`(node-gyp rebuild) 1쌍. X1은 설치 훅만 보므로 이번 표본에서는 영향이 없었다.
- package.json Feature(서비스와 학습 benign은 같은 manifest 경로)는 tarball 기준과 비교하면 2쌍이 달랐다(scriptEntryAdded 1, installScriptPresent 1: 위 `start`·암묵적 `install`). 학습 악성 행(archive tarball 기준)과 서비스(manifest 기준) 사이에 이런 차이가 생길 수 있다.
- 남은 위험: new 버전에만 `binding.gyp`가 생기는 경우 packument의 암묵적 install 훅 때문에 서비스의 installScriptAdded·X1 값이 학습 경로와 달라질 수 있다(이번 650쌍에는 없음). 연동 시 서비스 쪽 X1을 학습과 같은 tarball package.json 경로로 맞출지(권장, analyzer 호출 시 source의 package.json 사용), 현재 경로를 유지하고 차이를 감시할지 결정이 필요하다.

## 4. 연동 순서 제안 (승인 후)
analyzer PR #17 검토·병합 → depbee 별도 브랜치에서 pin·extractor·schema·P3·번들 교체(1~5) → 회귀 시험(7) → 문서(6) → PR 검토.
