# d08_campaign_loss
Calibration 규칙(R0·R1·R2) 적용에 따른 G2g 캠페인별 탐지 손실 분석. Validation 전용, 저장 점수만 사용(재학습·Test 없음). 결과는 `REPORT.md`.
- `code/analyze_campaign_loss.py`: 분석 코드. `run.sh`: 재현 명령.
- `results/campaign_by_seed.csv`(캠페인 × 모델 × 규칙 × 목표 × seed: n, detected, recall), `campaign_summary.csv`, `macro_drop_decomposition.csv`, `lost_campaigns.csv`,
  `score_position_3pct*.csv`(R0·R2 임계값 대비 악성 점수 위치), `k_sweep_*.csv`·`matched_fpr_A_vs_B.csv`(기술 비교용, 운영점 선택 아님), `guards.json`.
- CSV 실수는 `%.17g`. 읽을 때 `float_precision="round_trip"`을 쓸 것(목표 FPR 0.03 등도 기본 파서로는 일치하지 않는다).
