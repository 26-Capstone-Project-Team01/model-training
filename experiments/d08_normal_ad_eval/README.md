# d08_normal_ad_eval
정상 A~D(동결 650쌍)로 12개 운영점(A·B × R0·R1·R2 × 목표 3%·5%)의 그룹별 FPR을 평가한다. 저장된 최종 모델만 쓰며 재학습·Test 없음. 결과는 `REPORT.md`.
- `code/eval_normal_ad.py`(가드 G1~G3), 재현: `python -I -B code/eval_normal_ad.py --ws <d08_recovery> --exp <experiments> --pairs ../d08_normal_collection_main/results/pairs.csv --pairs-sha256 5a8c8b9f073dbfaa681060c38de2a13a0d467952648b2a3756d3bff7d1d40ddd --out <new dir>`
- `results/`: scores_ad.csv(쌍 × 모델 × seed 점수), thresholds_final_rules.json, fp_by_group_seed.csv, group_summary.csv, fp_pairs.csv, guards.json,
  population_share_estimate.json·population_weighted_fpr.csv(대략적 추정), c1_vs_validation.csv. CSV 실수는 `%.17g`, 읽을 때 `float_precision="round_trip"`.
