
# depbee | Model Training

**Machine Learning-based Malicious npm Package Update Detection**

2026 중앙대학교 소프트웨어학부 캡스톤디자인 Team 01

## 1. Overview

본 저장소는 npm 패키지의 버전 간 변화 정보를 활용하여 악성 업데이트를 탐지하는 depbee의 머신러닝 모델 학습, 검증 및 평가를 담당한다.

기존 버전과 신규 버전 사이의 코드 및 메타데이터 변화를 정적으로 분석하고, 추출된 Feature를 LightGBM 모델에 입력하여 악성 업데이트 여부를 판별한다.

본 프로젝트는 단순한 탐지율 향상뿐만 아니라 다음 사항을 주요 목표로 설정하였다.

- 데이터 누수 방지를 통한 신뢰성 있는 모델 평가
- 낮은 False Positive Rate에서 높은 악성 업데이트 탐지율 확보
- 다양한 공격 캠페인에 대한 탐지 성능 검증
- 모델 선정 과정 및 실험 결과의 재현성 확보

## 2. Detection Pipeline

```mermaid
flowchart LR
    A[Previous Version] --> C[Feature Extraction]
    B[New Version] --> C
    C --> D[27 Features]
    D --> E[LightGBM]
    E --> F[Malicious Score]
    F --> G[Calibrated Threshold]
    G --> H[Detection Result]
```

## 3. Dataset

모델의 학습 및 평가에는 npm 패키지의 버전 쌍을 사용하였다.

| Dataset | Number of Pairs |
|---|---:|
| Development Set | 5,338 |
| Test Set | 684 |
| **Total** | **6,022** |

D08 데이터에서 제외 기준에 해당하는 6개 쌍을 제거한 이후의 데이터 규모이다.

최종 평가 데이터의 구성은 다음과 같다.

| Class | Number of Pairs |
|---|---:|
| Malicious | 224 |
| Benign | 400 |
| Hard Benign | 60 |
| **Total** | **684** |

Hard Benign은 악성 업데이트와 유사한 특징을 포함하지만 실제로는 정상인 업데이트로, 모델의 오탐 성능을 보다 면밀하게 평가하기 위해 사용하였다.

## 4. Feature Engineering

최종 모델은 총 27개의 Feature를 사용한다.

| Feature Category | Number of Features |
|---|---:|
| Package.json | 6 |
| Obfuscation | 15 |
| Code Context (X1) | 6 |
| **Total** | **27** |

### 4.1 Package.json Features

패키지의 메타데이터 및 설치 과정에서 발생한 변경 사항을 분석한다.

- `installScriptPresent`
- `installScriptAdded`
- `scriptEntryAdded`
- `newDependencyAdded`
- `newDependencyCount`
- `updateType`

### 4.2 Obfuscation Features

JavaScript 코드 변경 과정에서 발생한 난독화 관련 특징을 분석한다.

- `obfChangedFileCount`
- `obfHexIdentRatioChange`
- `obfHexIdentRatioChangedCode`
- `obfHexNumberRatioChange`
- `obfHexNumberRatioChangedCode`
- `obfBracketAccessRatioChange`
- `obfBracketAccessRatioChangedCode`
- `obfEscapeDensityChange`
- `obfEscapeDensityChangedCode`
- `obfShortIdentRatioChange`
- `obfShortIdentRatioChangedCode`
- `obfMeanIdentLengthChange`
- `obfMeanIdentLengthChangedCode`
- `obfWhitespaceRatioChange`
- `obfWhitespaceRatioChangedCode`

### 4.3 Code Context Features

설치 스크립트 및 변경 코드의 실행 행위와 관련된 정보를 분석한다.

- `installHookNewProgramCount`
- `installHookArgsChanged`
- `installHookRefFileChanged`
- `installHookNewExternalExecCount`
- `addedProcExecCallCount`
- `addedNetworkCallCount`

구조적으로 존재하지 않는 Feature는 임의로 0으로 대체하지 않고, 정의된 스키마에 따라 LightGBM의 결측값 처리 기능을 활용하였다.

## 5. Training and Validation Strategy

### 5.1 Data Leakage Prevention

동일 패키지, 동일 공격 캠페인 또는 동일한 공격 코드가 학습 데이터와 검증 데이터에 중복되어 포함되는 경우, 모델의 일반화 성능이 과대평가될 수 있다.

이를 방지하기 위해 관련 데이터들을 그룹 및 연결 요소 단위로 관리하고 Group-based Cross Validation을 수행하였다.

최종 모델 비교는 D08 G2g 그룹 체계를 기반으로 진행하였다.

### 5.2 Cross Validation

- Group-based 5-Fold Cross Validation
- 10 Calibration Seeds
- 정상 데이터 전용 Calibration Set
- 동일 데이터 분할 조건에서 Feature Set 비교
- Recall, FPR, PR-AUC 및 Campaign-level Recall 평가

Calibration Seed를 변경한 반복 실험을 통해 특정 데이터 분할에 의존한 성능 향상이 아닌지 검증하였다.

### 5.3 Final Training Configuration

| Parameter | Value |
|---|---|
| Algorithm | LightGBM |
| Objective | Binary Classification |
| Feature Set | no_interval27 |
| Number of Features | 27 |
| Training Seed | 20261109 |
| Calibration Seed | 20261109 |
| Number of Boosting Rounds | 200 |
| Deterministic | True |
| Number of Threads | 2 |
| Sample Weight | Not Applied |
| Early Stopping | Not Applied |

최종 모델은 Development Set 전체를 그대로 학습한 것이 아니라, 확정된 D06 era 학습 조건에 해당하는 Fit 데이터로 학습하였다.

| Final Training Data | Number of Pairs |
|---|---:|
| Malicious Fit | 928 |
| Normal Fit | 1,379 |
| **Total Fit** | **2,307** |
| Normal Calibration | 460 |

## 6. Feature Set Comparison

Feature 구성과 운영 안정성을 검증하기 위해 다양한 Feature Set을 비교하였다.

최종 후보 모델은 다음과 같다.

| Model | Features | Description |
|---|---:|---|
| Model A | 28 | full28_noObfNew |
| Model B | 27 | no_interval27 |

Model B는 Model A에서 `updateInterval`을 제거한 모델이다.

### Validation Results — Target FPR 5%

10개 Calibration Seed를 사용한 교차검증 평균 결과이다.

| Metric | Model A (28) | Model B (27) |
|---|---:|---:|
| Recall | 96.83% | 96.29% |
| Actual FPR | 5.43% | **3.30%** |
| Hard Benign FPR | 15.36% | **9.62%** |
| PR-AUC | **0.9955** | 0.9893 |
| FPR Target Compliance | 2/10 | **10/10** |

Model A는 높은 탐지율과 PR-AUC를 보였지만, 목표 FPR을 초과하는 경우가 빈번하게 발생하였다.

Model B는 모든 Calibration Seed에서 실제 FPR 5% 이하를 유지하였으며, Hard Benign에 대한 오탐률도 상대적으로 낮았다.

최종적으로 12개의 모델 및 Calibration 운영점 후보를 비교하여 탐지율, 오탐률, 공격 캠페인별 탐지 성능 및 안정성을 종합적으로 고려한 Model B-R0@5%를 채택하였다.

## 7. Threshold Calibration

악성 업데이트 탐지에서는 단순히 0.5를 분류 임계값으로 사용하는 대신, 정상 Calibration 데이터의 예측 점수 분포를 기반으로 임계값을 결정하였다.

| Configuration | Value |
|---|---|
| Calibration Rule | R0 |
| Target FPR | 5% |
| Calibration Samples | 460 |
| Threshold | 0.04010378031560165 |

판정 기준은 다음과 같다.

```python
THRESHOLD = 0.04010378031560165

prediction = int(score >= THRESHOLD)
```

- `1`: Malicious
- `0`: Benign

여기서 Target FPR은 임계값 설정을 위한 목표값이며, 새로운 데이터에서의 실제 FPR을 보장하는 값은 아니다.

## 8. Final Model Performance

### D08 Test-684 Results

| Metric | Result |
|---|---:|
| **Recall** | **93.30%** |
| **False Positive Rate** | **2.61%** |
| Precision | 94.57% |
| F1-Score | 93.93% |
| PR-AUC | 0.9568 |
| ROC-AUC | 0.9635 |
| Macro Campaign Recall | 84.56% |
| Benign FPR | 2.25% |
| Hard Benign FPR | 5.00% |

### Confusion Matrix

| Actual / Predicted | Malicious | Benign |
|---|---:|---:|
| Malicious | 209 (TP) | 15 (FN) |
| Benign | 12 (FP) | 448 (TN) |

전체 악성 업데이트 224쌍 중 209쌍을 탐지하였으며, 정상 업데이트 460쌍 중 12쌍에서 오탐이 발생하였다.

> D08 Test-684는 이전 모델 개발 과정에서 반복적으로 사용된 평가 데이터이다. 따라서 위 성능은 완전히 독립적인 미관측 데이터에 대한 최종 일반화 성능으로 해석할 수 없다.

### Campaign-level Performance

| Campaign | Detected / Total | Recall |
|---|---:|---:|
| Canisterworm | 74 / 74 | 100.00% |
| Mastra / Easy Day JS | 112 / 119 | 94.12% |
| Debug / Chalk / DuckDB | 16 / 17 | 94.12% |
| Rspack / Vant | 5 / 10 | 50.00% |
| Individual Cases | 2 / 4 | 50.00% |

Macro Campaign Recall은 Individual Cases를 제외한 4개 캠페인을 기준으로 계산하였다.

## 9. Model Explainability

모델의 예측 결과를 해석하기 위해 Feature Importance와 SHAP 기반 분석을 활용하였다.

SHAP 분석은 각 Feature가 모델의 예측 결과에 미치는 기여도를 파악하고, 모델이 특정 특징에 과도하게 의존하는지 검토하는 데 사용하였다.

또한 정상 업데이트의 오탐 및 악성 업데이트의 미탐 사례를 분석하여 모델의 취약한 탐지 유형을 확인하였다.

- Feature Importance Analysis
- SHAP Analysis
- False Positive Analysis
- False Negative Analysis
- Campaign-level Analysis

기존 D04 및 D05 모델의 SHAP 분석 결과는 `results/plots/`에서 확인할 수 있다.

## 10. Repository Structure

```text
model-training/
├── data/
├── experiments/
├── models/
├── results/
│   ├── cv/
│   ├── feature_importance/
│   ├── fn_analysis/
│   ├── plots/
│   └── type_fpr/
├── scripts/
├── splits/
├── requirements.txt
└── train_model.py
```

| Directory | Description |
|---|---|
| `data/` | 학습 데이터 출처 정보 |
| `experiments/` | 모델 및 Feature 비교 실험 |
| `models/` | 학습된 LightGBM 모델 |
| `results/` | 성능 평가 및 분석 결과 |
| `scripts/` | 데이터 준비 및 실험 스크립트 |
| `splits/` | 데이터 분할 정보 |

최종 D08 모델 및 관련 실험은 `exp/d08-g2g-recovery` 브랜치에서 확인할 수 있다.

## 11. Experiment Artifacts

### D06 Feature Comparison

- [D06 Feature Comparison — 18 Models](experiments/d06_feature_comparison_18/README.md)

7개, 29개, 28개 Feature 구성을 비교한 18개 모델의 학습 결과, 데이터 분할 및 평가 기록이다.

### D08 Final Experiments

- [28 vs 27 Feature Comparison](https://github.com/26-Capstone-Project-Team01/model-training/tree/exp/d08-g2g-recovery/experiments/d08_g2g_f28_f27)
- [10-Seed Stability Analysis](https://github.com/26-Capstone-Project-Team01/model-training/tree/exp/d08-g2g-recovery/experiments/d08_seed10_stability)
- [Final Model Selection](https://github.com/26-Capstone-Project-Team01/model-training/tree/exp/d08-g2g-recovery/experiments/d08_final_selection)
- [Final Model Bundle](https://github.com/26-Capstone-Project-Team01/model-training/tree/exp/d08-g2g-recovery/experiments/d08_final_model)
- [Final Evaluation Report](https://github.com/26-Capstone-Project-Team01/model-training/blob/exp/d08-g2g-recovery/experiments/d08_final_model/REPORT.md)

## 12. Reproducibility

최종 모델의 주요 실행 환경은 다음과 같다.

| Library | Version |
|---|---|
| Python | 3.13.18 |
| LightGBM | 4.7.0 |
| pandas | 3.0.6 |
| NumPy | 2.5.3 |
| scikit-learn | 1.9.1 |

### Clone Repository

```bash
git clone https://github.com/26-Capstone-Project-Team01/model-training.git
cd model-training
git checkout exp/d08-g2g-recovery
```

### Final Model Artifacts

```text
experiments/d08_final_model/
├── bundle/
│   ├── model.txt
│   ├── manifest.json
│   └── bundle_meta.json
├── code/
├── test/
├── README.md
├── REPORT.md
└── INTEGRATION.md
```

최종 모델은 저장된 `B_no_interval27__seed20261109.txt` 모델을 별도의 재학습 없이 사용하였다.

모델 파일과 임계값, Feature 순서, 데이터 타입 및 결측값 처리 방식은 Bundle Metadata에 기록되어 있다.

실험 재현에 필요한 데이터 및 작업공간 구성과 세부 실행 명령은 [Final Model README](https://github.com/26-Capstone-Project-Team01/model-training/blob/exp/d08-g2g-recovery/experiments/d08_final_model/README.md)를 참고한다.

## 13. Limitations

본 모델에는 다음과 같은 한계가 존재한다.

- 일부 JavaScript 변경 기반 공격 캠페인에서 상대적으로 낮은 탐지 성능을 보인다.
- 코드 변경 없이 의존성 하나만 추가하는 특정 정상 업데이트에 대해 높은 오탐률이 발생한다.
- Hard Benign의 오탐률이 일반 Benign보다 높다.
- 반복적으로 사용된 개발 평가 데이터의 특성상 성능이 낙관적으로 추정될 가능성이 있다.
- 실제 npm 생태계의 업데이트 분포를 완전히 반영하지 못하므로, 운영 환경의 실제 FPR은 별도의 검증이 필요하다.

향후에는 독립적인 신규 공격 데이터에 대한 검증, 정상 업데이트 유형별 오탐 감소 및 공격 캠페인 간 일반화 성능 개선이 필요하다.

## 14. Conclusion

depbee는 npm 패키지의 버전 간 변화에 기반하여 악성 업데이트를 탐지하는 머신러닝 기반 보안 시스템이다.

본 프로젝트에서는 단순히 높은 탐지율을 달성하는 것을 넘어, 데이터 누수 방지, 그룹 기반 교차검증, Calibration 및 반복 실험을 통해 모델 성능의 신뢰성과 운영 안정성을 확보하고자 하였다.

최종적으로 27개 Feature를 사용하는 LightGBM 모델을 채택하였으며, D08 Test-684 평가에서 **Recall 93.30%, FPR 2.61%**를 기록하였다.

---

**Chung-Ang University | School of Computer Science and Engineering**

2026 Capstone Design · Team 01 · depbee
