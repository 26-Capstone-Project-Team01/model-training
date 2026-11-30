# 편향 검증용 정상 데이터 A~D 본 수집 계획 (사전 등록, 실행 전 확정)

작성 2026-11-30. 근거: `experiments/d08_plans/DATA_COLLECTION_PLAN.md`, 시험 수집 `experiments/d08_normal_collection_trial/`.
이 문서는 본 수집 실행 전에 후보 풀·seed·선별·정상 검증·기준 자료·종료 조건을 고정한다. 수집 결과를 보고 절차를 바꾸지 않는다.
절차를 바꿔야 하면 이 문서를 고치지 않고 변경 사유와 함께 별도 문서로 남기고 처음부터 다시 수집한다.

## 0. 원칙
- 평가 전용 데이터다. 학습·calibration·임계값 결정에 쓰지 않는다.
- **수집 중 모델 점수·탐지 결과를 계산하지 않는다.** 수집 코드는 모델을 읽지 않는다.
- **패키지 코드·설치 스크립트를 실행하지 않는다.** tarball은 무결성 확인(sha512 integrity, 없으면 sha1 shasum) 후 `tarfile filter="data"`로 임시 디렉터리에 풀어 텍스트로만 읽고 지운다. tarball은 저장하지 않으며 공개 저장소에 올리지 않는다.
- 정상 여부가 불확실한 쌍(제외·보류)은 목표 개수를 채우기 위해 포함하지 않는다. 목표에 못 미치면 미달 그대로 보고한다.
- 악성 코드 원문, 설치 훅 명령 원문, deprecation 문구 원문은 저장하지 않는다(해시·분류만 기록).

## 1. 그룹 정의 (기존과 같음)
- cond1 = updateInterval ≥ 90일. cond2 = newDependencyCount == 1 그리고 installScriptAdded == 0 그리고 obfChangedFileCount == 0(JS 변경 없음).
- A = cond1만, B = cond2만, C = 둘 다, D = 둘 다 아님. 최종 그룹은 tarball에서 추출한 Feature 값으로 정한다.
- 목표: **A 200, B 200, C 50, D 200쌍.** 그룹별 목표에 도달하면 그 그룹은 더 받지 않는다(초과 수집 없음).

## 2. 후보 패키지 풀 (고정)
- npm search API(`/-/v1/search`, `size=250`, `popularity=1.0`, 첫 페이지만).
- 쿼리: 기존 benign 샘플러의 `SEARCH_QUERIES` 36개 그대로 + **추가 80개**(B 200쌍을 위한 풀 확장, 일반 개발 주제 단어로 실행 전에 고정):
  markdown, json, yaml, string, array, object, file, path, url, color, image, svg, chart, animation, icon, font, i18n, template, router, state, form, table, editor, schema, mock, benchmark, compression, hash, jwt, oauth, websocket, queue, cache, redis, mongodb, postgres, sql, orm, email, pdf, csv, xml, terminal, prompt, plugin, middleware, monorepo, bundler, rollup, vite, postcss, sass, jest, mocha, format, git, github, deploy, serverless, lambda, kubernetes, monitoring, metrics, analytics, debug, error, retry, polyfill, browser, mobile, electron, wasm, sdk, storage, upload, search, event, theme, layout, storybook
- 제외: 데이터 저장소(npm-malware-package-pairs `4eee000`, D08 `2c48bd83`과 baselines·malicious_pair_groups 동일)의 모든 패키지 5,158개(악성 archive, benign, hard benign, holdout, excluded).
- 풀은 2026-11-30T05:06:58Z에 한 번 만들어 `pool/pool.csv`로 동결했다: **23,425 패키지**(기존 쿼리에서 6,103, 추가 쿼리에서 17,322), sha256 `36637f0fb837a831a5e5d33d3332da5990e6cf8a71d196bfed6a2a6c2a1ae29b`. 수집 코드는 이 해시를 확인한 뒤 시작한다.
- 한계: 풀은 여전히 "검색 상위 인기 패키지" 모집단이다(기존 benign 표본과 같은 성격).

## 3. Seed와 순서
- 수집 seed **20261130**.
- 패키지 순서: 풀을 이름순 정렬 후 `random.Random(20261130).shuffle`. Pass 1·2 모두 이 순서.
- 패키지 안의 무작위 선택은 패키지별 독립 난수 `random.Random("20261130:<pass>:<package>[:<group>]")`(Python 문자열 seed, 처리 순서와 무관하게 재현). 후보 버전 목록은 semver 순으로 정렬한 뒤 섞는다.

## 4. 선별 절차
### 4.1 1차(메타데이터, 패키지마다)
- packument slice(`baseline_rule.fetch_slice`)에서 stable 버전(prerelease·snapshot 제외)마다 `select_baseline`으로 old를 정한다. OSV dump MAL 또는 OpenSSF 항목에 걸리는 버전은 new·old 후보에서 뺀다.
- **new 버전 공개 시각이 2026-10-31T00:00:00Z 이전**인 쌍만 후보로 한다(기준 시점 2026-11-30보다 30일 이상 지나 악성 보고가 반영될 시간을 둔다).
- 간격·newDependencyCount(dependencies + optionalDependencies)·installScriptAdded로 메타 그룹을 정한다(JS 조건 제외).
### 4.2 Pass 1 (B, C)
- 순서대로 패키지를 돌며, C가 아직 필요하고 C 후보가 있으면 C 후보를 무작위 순서로 **최대 3개**, 그다음 B가 필요하고 B 후보가 있으면 B 후보를 최대 3개 시도한다.
- 시도 = old·new tarball 정적 추출 → 최종 그룹 = 시도 그룹이고 정상 검증(5절)을 통과하면 확보. **최종 그룹이 다르면(JS 변경 등) 버리고 A·D로 옮기지 않는다**(시험의 C→A 전환 금지).
- B·C 목표를 모두 채우거나 종료 조건(8절)에 걸리면 Pass 1을 끝낸다.
### 4.3 Pass 2 (A, D)
- 같은 순서로 풀을 다시 돌며, Pass 1에서 확보된 패키지와 제외·보류된 패키지는 건너뛴다.
- 패키지에서 아직 필요하고 후보가 있는 그룹(A, D) 중 하나를 무작위로, 그 그룹의 후보 버전 하나를 무작위로 고른다(최근 버전 우선 없음). 1회 시도.
### 4.4 중복·집중 제한
- 패키지당 1쌍(전 그룹 통틀어), scope당 최대 3쌍.
- 한 패키지에서 제외·보류가 나오면 그 패키지는 이후 모든 시도에서 뺀다.

## 5. 정상 여부 검증 (확보 쌍 모두, 판정 규칙 고정)
| 검사 | 자료 | 판정 |
|---|---|---|
| 악성 advisory (버전) | OSV dump MAL-*, OpenSSF malicious-packages | old 또는 new가 걸리면 **제외**(`mal_advisory_*`). 매칭은 기존 `OsvMalIndex`와 같다(versions 목록이 있으면 목록만, 없으면 SEMVER range) |
| 악성 이력 (패키지) | 위 두 자료 | 해당 패키지에 MAL 항목이 하나라도 있으면 **제외**(`package_has_mal_history`) |
| GitHub 악성 advisory | GitHub Advisory DB reviewed + OSV dump GHSA | summary가 malicious package·code·version·release, `malware`·`compromised`·`backdoor`·`embedded malicious`에 걸리거나 CWE-506인 항목. 버전 범위에 걸리면 **제외**(`ghsa_malicious_*`), 패키지에 있으면 **제외**(`package_has_ghsa_malicious_history`). 일반 취약점 GHSA는 id만 기록 |
| 추가된 의존성 | OSV MAL·OpenSSF(패키지 전체 악성 항목), D08 악성 쌍의 addedDependencies | 새로 추가된 의존성이 걸리면 **제외**(`added_dependency_malicious`, 이름은 해시로 기록) |
| 악성 payload 일치 | D08 `malicious_pair_groups.csv` | 변경 JS 파일 SHA-1이 `largestChangedJsSha1` 집합에 있거나 `changedJsSetSha1`이 같으면 **제외** |
| 로더 계열 표지 | 변경 JS(추가·수정) 정적 regex, 파일당 앞 200만 자 | `scan_hidden_raw.py`의 5개 표지(version_tag, version_tag_globalThis, global_V, global_r_require, dollar_underscore_array) 또는 한 줄에서 공백·탭 100개 이상 뒤 코드 → **보류**(포함 안 함). eval/Function·fromCharCode·문자열 배열 회전은 기록만 |
| 설치 훅 | new 버전에서 새로 생기거나 바뀐 preinstall/install/postinstall 명령 문자열 | URL, curl/wget 등 다운로드 도구, `node -e/-p`, sh로의 파이프·`sh -c`, base64·\x 인코딩, powershell 중 하나라도 있으면 **보류**. 명령은 `sha1("<key>=<cmd>")[:16]`만 기록 |
| registry 상태 | packument | new의 deprecated 문구가 malicious·malware·compromis·hijack·backdoor 등에 걸리면 **제외**, 그 밖의 deprecated는 기록만. `x.y.z-security` 버전(npm 보안 대체) 또는 `time.unpublished`가 있으면 **제외** |
- 제외 = 악성·탈취 근거가 있음, 보류 = 정적 표지로 정상 여부를 확정할 수 없음. 둘 다 데이터에 넣지 않고 사유만 기록한다. 보류 쌍은 이번 수집에서 수동 판정하지 않는다.
- 정적 검사는 알려진 계열 표지와 advisory 대조일 뿐, 새로운 악성 업데이트가 없음을 보장하지 않는다(한계로 보고).

## 6. 기준 자료 (시점·버전 고정, `refdata_versions.json`)
| 자료 | 버전 |
|---|---|
| OSV npm dump `all.zip` | 2026-11-30T05:00:21Z 수신, Last-Modified 2026-11-30 04:18:12 GMT, generation 1796012292749130, 222,709,714 bytes, sha256 `36700692…14aaf20ff`, MAL 225,044·GHSA 8,187 |
| OpenSSF `ossf/malicious-packages` | commit `9eece0171a22fb401a12abde72d9a376acff12f5`(2026-11-30T04:00:12Z), `osv/malicious/npm` 225,051개(withdrawn 제외) |
| GitHub Advisory DB `github/advisory-database` | commit `677dfffe91147d4659fbd0501dffa62859ed7133`(2026-11-30T03:36:13Z), `advisories/github-reviewed` 38,048개 중 npm 8,184개, 악성 규칙 해당 462개 |
| 데이터 저장소 | `4eee000`(D08 `2c48bd83`과 baselines·malicious_pair_groups 동일) |
| depbee-analyzer | `d56738c`(PR #17 `feat/x1-code-context`, Draft). package_json·obfuscation extractor는 학습에 쓴 feature-extractor `391e546`과 모듈 이름 외 동일 |
- registry 정보(packument, tarball)는 수집 시점에 받으며 시각을 기록한다. GitHub Advisory API는 이 환경에서 막혀 있어 저장소 사본으로 대조한다.

## 7. Feature 추출과 검증
- 학습 경로 재현: package_json·obfuscation은 packument manifest(registry 행의 batch-manifest와 같음)와 packument 공개 시각, X1(code_context)은 tarball의 package.json과 고정 시각 1970-01-01(`extract_x1.py`와 같음). 소스 루트는 `loader._locate_package_root`.
- 실행 전 검증(완료, 9절): D08 Train의 registry 쌍(benign 30 + hard benign 10, seed 20261130)을 같은 함수로 다시 추출해 저장된 학습 Feature 29개 + X1 6개와 비교한다. 모두 일치해야 수집을 시작한다.
- 수집 중 검증: 메타데이터 값(간격·newDependencyCount·installScriptAdded)과 추출값 일치(불일치 쌍은 확보하지 않음), X1 상태(실패는 `x1_status`에 기록하고 Feature는 빈 값, 확보는 하되 보고서에서 따로 센다).
- 수집 후 검증: 그룹 재계산, 모델 입력 28개 Feature 결측·범위 요약. **모델 점수는 계산하지 않는다.**

## 8. 종료 조건과 최대 조사 범위
- 정상 종료: 그룹별 목표 도달(Pass 1: B·C, Pass 2: A·D).
- 상한: 동결 풀 23,425패키지 전체(재검색·풀 추가 없음), 2차 시도 최대 9,000회, 전체 실행 최대 10시간. 상한에 걸리면 그 시점까지 확보한 쌍으로 끝내고 미달을 보고한다.
- 실패한 packument·tarball(네트워크, 무결성 불일치, 추출 오류)은 재시도하지 않고 사유를 기록한다.

## 9. 실행 전 검증 결과
- 자체 시험(`validation/selftest.json`): 그룹 규칙, MAL versions 우선 매칭, 패키지 전체 악성 판정, GHSA 범위·summary 규칙, 로더 표지·공백 뒤 코드, 설치 훅 표지(변경 없는 훅 무시), deprecation 규칙, 난수 재현, 값 비교. 12/12 통과.
- Feature 동등성(`validation/parity_*`): 40쌍 모두 35개 Feature 일치(불일치 0셀). 표본에서 JS 변경 25쌍, 새 의존성 4쌍, 설치 훅 존재 3쌍, X1 값이 0이 아닌 쌍은 4쌍뿐이라 X1의 실행·네트워크 호출 항목은 이 표본으로 충분히 검증되지 않았다(D06/D08 X1 추출 때의 parity 결과에 의존).
- 소규모 시범 실행(`validation/dryrun_*`, 목표 A3·B3·C1·D3, 같은 seed·풀, 본 결과와 별도): 31회 시도, 확보 10쌍, 그룹 변경 20, 보류 1(공백 뒤 코드 표지), 오류 0. 메타-추출 일치 31/31. 시범 결과는 본 수집에 넣지 않는다(본 수집은 새 캐시로 처음부터 다시 실행).

## 10. 시험 수집 53쌍의 처리
- 그대로 편입하지 않는다. 시험 패키지는 동결 풀에 포함되어 있으며(같은 기존 쿼리), 이 절차로 처음부터 다시 처리된다. 같은 쌍이 다시 뽑힐 수 있지만 5절 검증을 통과해야 한다. 수집 후 시험 쌍과의 겹침만 보고한다.

## 11. 산출물 (`experiments/d08_normal_collection_main/`)
- 공개: `PLAN.md`, `code/collect_main.py`, `config.json`, `pool/`, `refdata_versions.json`, `validation/`, 수집 후 `results/`(확보 쌍과 Feature·검증 기록, 시도 전체 기록(해시·분류만), 통계), `REPORT.md`.
- 공개하지 않음: tarball(저장하지 않음), packument slice 캐시, 기준 자료 사본(OSV dump, 두 git 사본; 버전만 기록).
