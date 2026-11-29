# D08 후속 작업 계획 문서

브랜치 `exp/d08-g2g-recovery`. 실행 전 계획(사전 등록)을 유실되지 않게 보존한다. 문서의 결정·조건은 작성일 기준이며, 실행 결과는 각 실험 폴더에 따로 남긴다.

| 문서 | 내용 | 상태 |
|---|---|---|
| `BRANCH_ARCHIVE_PLAN.md` | model-training 삭제 후보 브랜치 20개의 전체 SHA ↔ `archive/` 보존 tag 대응표, 링크 영향 | 결정: `archive/` 접두 tag. 노션 링크 수정 전까지 tag 생성·브랜치 삭제 보류 |
| `X1_PARITY_TEST_PLAN.md` | depbee-analyzer PR #17 X1 추출기의 학습 경로 ↔ DepBee 서비스 경로 값 일치 검증, package.json 출처 차이, 결측 정책(P3, L1/L2/L3 구분) | 계획. 서비스 코드 수정·PR #17 병합 보류 |
| `SEED10_PLAN.md` | 10 calibration seed 안정성 검증(28·27개, G2g fold 고정, 지표·가드·산출물) | 사전 등록 초안 |
| `DATA_COLLECTION_PLAN.md` | 편향 검증용 정상 데이터 A~D 그룹 수집 절차, 기존 수집 코드·baseline 규칙 재사용 | 계획. 대규모 수집 보류 |
관련: `experiments/d08_feature_bias_audit/DATA_PLAN.md`(그룹 정의·목표 수·평가 기준), model-training PR #17(`d06_fn_samples.csv` 정화, 병합 전).
