# 편향 검증용 정상 데이터 A~D 그룹 소규모 시험 수집

브랜치 `exp/d08-g2g-recovery`. 계획 `experiments/d08_plans/DATA_COLLECTION_PLAN.md`의 시험 단계. 결과와 본 수집 규모: `REPORT.md`.
**정상 여부 검증 일부 미완료**(GitHub Advisory 대조, 악성 계열 표지 검사 안 함). 모델 점수·탐지 결과는 계산하지 않았다. 패키지 코드는 실행하지 않았다.

| 경로 | 내용 |
|---|---|
| `code/collect_trial.py` | 후보 풀 → 메타데이터 1차 선별 → tarball 무결성 확인·정적 Feature 추출 2차 확정 → OSV 대조 |
| `results/trial_pairs.csv` | 2차까지 진행한 291쌍(패키지·버전·baseline 단계·1차/2차 그룹·Feature 값·OSV·확보 여부·쌍별 비용). 확보 53쌍(`kept=True`) |
| `results/trial_stats.json` | 선별률, 확정률, 비용(HTTP 횟수·바이트·시간) |
| `results/environment.json` | 데이터 저장소·analyzer commit, OSV dump 해시·수신 시각, 수집 시각, 쓰지 못한 검증 |
| `run.sh`, `code/requirements.txt` | 재실행 방법(registry·OSV가 바뀌므로 결과는 같지 않을 수 있음) |
저장하지 않은 것: tarball 원본·압축 해제본, packument 캐시(재생성 가능).
