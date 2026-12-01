# d08_final_model
최종 모델 번들(D08 G2g 27개 Feature LightGBM, B-R0@5%, calibration seed 20261109)과 단일 모델 Test 평가·서비스 연동 검토. 결과·한계는 `REPORT.md`, 서비스 변경 사항은 `INTEGRATION.md`.

## 파일
- `bundle/model.txt`, `bundle/manifest.json`(DepBee manifest 형식), `bundle/bundle_meta.json`(Feature 순서·타입·결측, 임계값 정확값·hex·규칙, 출처 해시)
- `test/`: Test-684 단일 모델 결과(`test_metrics.json`, `test_campaign_recall.csv`, `test_scores.csv`, `guards.json`)
- `bundle_verification.json`: DepBee `LightGBMPredictor`로 읽은 번들의 점수 비트 일치 확인
- `x1_path_parity/`: X1 학습 경로(tarball package.json) vs 서비스 경로(packument manifest) 비교(정상 A~D 650쌍)
- `code/`: `eval_test_final.py`, `verify_bundle.py`, `x1_path_parity.py`

## 재현
환경: Python 3.13.18, lightgbm 4.7.0, pandas 3.0.6, numpy 2.5.3, scikit-learn 1.9.1, requests, semver. `<ws>`는 D08 복구 작업공간(`d08_recovery`: run_m1m4.py, pr13_snapshot.py, final_g2f/, full_compare/, inputs/, test_input/test.csv).
1. 번들: `bundle/model.txt`는 `d08_seed10_stability/stageA/models/B_no_interval27__seed20261109.txt`의 복사본(sha256 `63602caa…`). 임계값은 `d08_seed10_stability/stageA/thresholds.json`의 `stage=final, model=B_no_interval27, cal_seed=20261109, target_fpr=0.05` 값. 재학습 없이 만든다.
2. Test: `python -I -B code/eval_test_final.py --ws <ws> --exp <experiments> --bundle bundle --out <new dir>` → 가드 5개 통과, `test_metrics.json` 동일.
3. 서비스 형식 확인: `python -I -B code/verify_bundle.py --ws <ws> --exp <experiments> --depbee <depbee checkout> --out <file>`(DepBee 코드는 읽기만 함).
4. X1 경로 비교: `python -I -B code/x1_path_parity.py --analyzer-src <depbee-analyzer d56738c src> --pairs ../d08_normal_collection_main/results/pairs.csv --out <new dir>`(registry에서 tarball을 받아 정적으로만 읽음).
점수 계산에 쓰는 Feature 인코딩: bool 1/0, updateType은 pandas Categorical [major, minor, patch](서비스는 같은 위치 코드), 결측 NaN. CSV 실수는 `%.17g`, 읽을 때 `float_precision="round_trip"`.

## 서비스 연동 확인 (2026-11-30)
- depbee 작업 브랜치 `claude/sleepy-mayer-iyyvky`(`2f1a710`, main 미변경)에 이 번들과 X1 추출(tarball package.json, 분석기 PR #17 `d56738c`)을 연동했다.
- `code/service_e2e.py` → `service_e2e/`: 실제 npm registry에서 정상 A~D 40쌍(그룹당 10)을 depbee `check_package`로 검사해 비교 기준 버전·모델 feature 27개·점수(비트)·판정이 학습과 40/40 같음을 확인했다. 위험 판정 16쌍은 모두 B·C 그룹(C1 조건).
- 2026-12-01: 분석기 PR #17이 main(`453d6b5`, tree = `d56738c`)에 병합되어 depbee 작업 브랜치의 고정 커밋을 `453d6b5`로 바꿨다(`93c8006`). 전체 테스트와 실제 패키지 40쌍 확인을 다시 실행해 같은 결과를 얻었다. depbee PR: https://github.com/26-Capstone-Project-Team01/depbee/pull/64
