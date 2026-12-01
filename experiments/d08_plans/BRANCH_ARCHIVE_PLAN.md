# model-training 브랜치 보존 계획 (초안, 실행 전)

작성 2026-11-29. 원격 브랜치 29개(main 포함), tag 0개(검토 시점). 이후 정화 PR용 `fix/sanitize-d06-fn-samples`가 추가되어 30개(model-training PR #17, 병합 전, 삭제 후보 아님). 아래 SHA는 원격(`git ls-remote`)과 일치 확인.
브랜치 삭제·tag 생성은 승인 전까지 하지 않는다.

## 1. 삭제 후보 20개와 보존 tag
19개 D06 브랜치는 모두 `exp/d06-x3-test-final`(df491c1)에 포함된다. `claude/busy-heisenberg-u3j88n`은 다른 브랜치에 포함되지 않는다(고유 commit 1개).
| 브랜치 | HEAD commit (전체 SHA) | 보존 tag (제안) | 저장소 내 이름 참조 |
|---|---|---|---|
| exp/d06-alt-models | 08b105ef02ac7fffbcfe60d8623d63b3d6f7194e | archive/exp/d06-alt-models | 0 |
| exp/d06-es-dependency | db941bbf2e516b6757a84d1b6d695e28f99a487a | archive/exp/d06-es-dependency | 0 |
| exp/d06-final-compare | 2a9187d70f54967b15ddf1dfaa468efb8ded4a3d | archive/exp/d06-final-compare | 0 |
| exp/d06-full35-compare | 03ac937a6c1e28729018b242a83dea8a50a97ee4 | archive/exp/d06-full35-compare | 1 파일 |
| exp/d06-gs24-followup | 3c1f24a3cd12a853c796f43ca131708e38aa0f1a | archive/exp/d06-gs24-followup | 0 |
| exp/d06-hb-typewise | 94ee23207fd97c2fc5ce0e7cd0ef9be330e6a321 | archive/exp/d06-hb-typewise | 2 파일 |
| exp/d06-mgv-hpo | b269d9ae1bc5a2c67d2b584f4327c93d9b4fc3ed | archive/exp/d06-mgv-hpo | 0 |
| exp/d06-test-eval | d3c0c0d80a351c6d2f5b8fdb41a078b409511299 | archive/exp/d06-test-eval | 0 |
| exp/d06-test-eval-prep | 320919b95bca6e147313bcfba09dce046b520457 | archive/exp/d06-test-eval-prep | 0 |
| exp/d06-test-followup | cc35cd89b2556dad1508708ea89f8077542f11c8 | archive/exp/d06-test-followup | 0 |
| exp/d06-test674-dev | 380b1e836e9cc137038af53c86eea68ce8c14b92 | archive/exp/d06-test674-dev | 0 |
| exp/d06-x1-blend-a | a4a5280ed256924090d8a2b8b1e165324b42eddd | archive/exp/d06-x1-blend-a | 3 파일 |
| exp/d06-x1-candidate-analysis | 45cc2921ac86e9d7ce94746aa1c1fcc9997481fb | archive/exp/d06-x1-candidate-analysis | 1 파일 |
| exp/d06-x1-cause-analysis | 9846690bec314c145e1a7735606d097e06db8ed8 | archive/exp/d06-x1-cause-analysis | 0 |
| exp/d06-x1-extraction | 5a1a61eff7ef3d34a4f33b0789a2dd14d21421bd | archive/exp/d06-x1-extraction | 2 파일(이번 결측 감사 보고서 포함) |
| exp/d06-x1-fair-compare | 55ced8c7087ae6414e381c0ea6a98b60e54beaed | archive/exp/d06-x1-fair-compare | 3 파일 |
| exp/d06-x2-feasibility | cfac2fd3ddebbfd2e15133b7d08ea6162a4666ad | archive/exp/d06-x2-feasibility | 0 |
| exp/d06-x3-design | d8930ab2ce576f28211d211cdbfadde7f9c3d9d0 | archive/exp/d06-x3-design | 2 파일 |
| exp/d06-x4-rel-update | 5824745ac4977909aedee64dec0b71edeb018ec5 | archive/exp/d06-x4-rel-update | 0 |
| claude/busy-heisenberg-u3j88n | 49a92b67501100a45bb4f86e282893aff965fe3c | archive/claude/busy-heisenberg-u3j88n | 1 파일(PROJECT_HANDOFF.md, 20개 브랜치에 공통) |
삭제 대상이 아님(유지): main, exp/d06-x3-test-final, exp/d06-w1-component-weight(PR #14), exp/blend-a-integration-check(PR #16),
exp/d07-d08-attack-type-survey, exp/d08-full-model-compare(g2g-recovery가 main에 반영된 뒤 재검토), exp/d08-g2f-group-leakage, exp/d08-g2f-final-test, exp/d08-g2g-recovery.

## 2. 링크·이름 참조 영향
- 저장소 파일, model-training PR 본문·댓글, depbee·depbee-analyzer·데이터 저장소에는 `github.com/.../model-training/tree|blob/<브랜치>` 형식 링크가 없다(전수 검색).
- 저장소 밖(보고서, 슬라이드, 메신저, 위키 등)의 링크는 검색할 수 없다. `.../tree/exp/d06-...` 링크는 브랜치를 지우면 404가 된다.
- `archive/` 접두 tag는 commit을 보존하지만 기존 이름의 링크·`git checkout <브랜치명>`을 살리지 않는다.
  기존 이름을 그대로 살리려면 브랜치 삭제 직후 **같은 이름의 tag**를 만드는 방법이 있다(GitHub의 `tree/<이름>` URL은 tag도 연다).
  브랜치와 tag가 같은 이름으로 동시에 있으면 git이 "ambiguous refname" 경고를 내므로, 반드시 삭제 후 생성한다.
- 결정(2026-11-29): `archive/` 접두 tag를 쓴다. 노션 등 외부 링크를 먼저 고친 뒤 tag 생성·브랜치 삭제를 한다.
- 이전 제안: (1) `archive/...` tag와 같은 이름 tag 중 하나를 팀이 고른다, (2) main에 `BRANCH_ARCHIVE.md`(브랜치명 → SHA → tag 대응표)를 둔다,
  (3) 외부 문서 담당자에게 대응표를 공유하고 일정 기간 뒤 삭제한다.

## 3. 정화와 브랜치의 관계
`results/fn_analysis/d06_fn_samples.csv`는 main에서 갈라진 모든 브랜치(28개)에 같은 원문 사본이 있다. main의 현재 파일을 정화해도
다른 브랜치·tag가 가리키는 commit에는 원문이 남는다. 브랜치 삭제나 tag 보존 역시 history에서 원문을 지우지 않는다.

## 4. 최종 분류 (2026-12-01 재확인, 삭제·tag 생성은 하지 않음)
원격 브랜치 30개(main 포함), tag 0개. 1절 표의 20개 HEAD SHA는 2026-11-29 기록과 모두 같다. 포함 관계는 GitHub compare(`base...head`)로 다시 확인했다.

**A. 삭제 가능(내용이 다른 브랜치에 모두 있음) – 19개**
`exp/d06-alt-models`, `exp/d06-es-dependency`, `exp/d06-final-compare`, `exp/d06-full35-compare`, `exp/d06-gs24-followup`, `exp/d06-hb-typewise`, `exp/d06-mgv-hpo`,
`exp/d06-test-eval`, `exp/d06-test-eval-prep`, `exp/d06-test-followup`, `exp/d06-test674-dev`, `exp/d06-x1-blend-a`, `exp/d06-x1-candidate-analysis`, `exp/d06-x1-cause-analysis`,
`exp/d06-x1-extraction`, `exp/d06-x1-fair-compare`, `exp/d06-x2-feasibility`, `exp/d06-x3-design`, `exp/d06-x4-rel-update`
- 모두 `exp/d06-x3-test-final`(`df491c1`)의 조상이다(compare: behind 0). 그 브랜치를 보존하는 동안 commit은 사라지지 않는다.
- 2절 결정대로 `archive/<브랜치명>` tag를 만든 뒤 삭제한다. 브랜치 이름 링크(노션 등)를 먼저 tag 또는 보존 브랜치 링크로 고친다.

**B. tag를 만든 뒤에만 삭제 가능 – 1개**
- `claude/busy-heisenberg-u3j88n`(`49a92b6`): main에서 32 commit 전에 갈라진 고유 commit 1개(D05-E00 candidate B·pre-fix baseline 모델, 분석, 분할 파일)가 다른 어느 브랜치에도 없다. `archive/claude/busy-heisenberg-u3j88n` tag 생성이 삭제의 전제 조건이다.

**C. 보존 – 10개**
| 브랜치 | 이유 |
|---|---|
| `main` | 기본 브랜치 |
| `exp/d06-x3-test-final` | D06 최종 결과, A의 19개 브랜치 commit을 모두 포함 |
| `exp/d06-w1-component-weight` | 열린 PR #14 |
| `exp/blend-a-integration-check` | 열린 PR #16 |
| `fix/sanitize-d06-fn-samples` | 열린 PR #17(정화, 병합 전) |
| `exp/d07-d08-attack-type-survey` | 고유 commit 1개(D07/D08 공격 유형 조사) |
| `exp/d08-g2f-group-leakage` | 고유 commit 1개(G2f 60-run 누출 검증) |
| `exp/d08-g2f-final-test` | 고유 commit 1개(G2f 최종 12모델·Test 1회) |
| `exp/d08-full-model-compare` | `exp/d08-g2g-recovery`에 모두 포함되지만 그 브랜치가 main에 반영되기 전까지 유지(반영 후 A로 옮길 수 있음) |
| `exp/d08-g2g-recovery` | D08 최종 모델·선정·정상 데이터·연동 기록. main 반영(별도 PR)은 미정 |

**남은 결정**: (1) 노션 등 외부 링크 수정 후 A·B의 `archive/` tag 생성과 삭제 실행, (2) `exp/d08-g2g-recovery`의 main 반영 여부(반영하면 `exp/d08-full-model-compare`도 A로 이동 가능).
