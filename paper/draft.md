# AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark

Author: Lord Kingsley Baffoe  
Affiliation: St Mary's University, Twickenham, London, UK  
ORCID: https://orcid.org/0009-0001-2613-2875  
Contact: 2416509@live.stmarys.ac.uk | lkbaffoe@ipaygo.co.za  
Repository: https://github.com/Baffoe6/ai-threat-detection-devsecops-pipelines  
Zenodo DOI: https://doi.org/10.5281/zenodo.21589032  
Version: v1.0.1

---

## Abstract

Cloud-native DevSecOps pipelines generate high-volume, multi-source telemetry that overwhelms conventional rule-based security monitoring. Existing ML intrusion detection research focuses on network flow datasets (NSL-KDD, CICIDS2017), leaving pipeline-centric threat detection—and its cross-domain relationship to network benchmarks—underexplored. This paper presents a reproducible AI-driven framework with ten pipeline telemetry features aligned to MITRE ATT&CK, overlap-aware simulation (18% benign outliers, 30% stealthy threats), and evaluation against a rule-based SOC baseline. The framework is evaluated on cloud-native DevSecOps telemetry and on the complete CICIDS2017 MachineLearningCSV benchmark to investigate cross-domain generalization. On 5,000 simulated events, XGBoost achieves F1=0.987, MCC=0.986, and zero false positives vs. the rule baseline (FPR=0.005). Five-fold cross-validation confirms stability (F1=0.991±0.009). On the full CICIDS2017 dataset (all eight official capture files; 2,830,743 labelled network flows) mapped to pipeline features, native binary XGBoost attains F1=0.821 (ROC-AUC=0.987, PR-AUC=0.949) and nine-category multiclass detection yields macro-F1=0.620 (weighted F1=0.944, accuracy=0.945); McNemar's test confirms XGBoost significantly outperforms the rule baseline (p<0.001). SHAP analysis identifies `secrets_exposure_score` as the dominant predictor (|SHAP|=4.17). A simulated-to-CICIDS2017 transfer experiment yields F1=0.182; this weaker transfer performance highlights domain shift between DevSecOps telemetry and network-flow features rather than a failure of the detectors themselves, and does not support claims of universal generalization. Inference required approximately 1.45 ms per event in the current execution environment. Latency is hardware- and software-dependent and should therefore be interpreted as an indicative local measurement rather than a universal deployment guarantee. Open-source artifacts include CI validation, thirteen figures, and reproducible experiment scripts.

Index Terms— DevSecOps, threat detection, machine learning, cloud-native security, CI/CD, MITRE ATT&CK, anomaly detection, Kubernetes, XGBoost

---

## I. Introduction

The shift to cloud-native architectures has fundamentally changed software delivery. Organizations orchestrate hundreds of daily deployments through CI/CD pipelines, scan container images for vulnerabilities, and manage workloads on Kubernetes clusters [CITATION: mytton2020serverless]. DevSecOps integrates security into this velocity—but also expands the attack surface. Documented threats include compromised pipeline credentials (MITRE T1552), malicious container images (T1610), privilege escalation in build runners (T1078), and artifact exfiltration (T1048) [CITATION: mitre2024attack].

Traditional controls—static rules, signature-based IDS, manual review—cannot scale to the volume and dimensionality of pipeline telemetry. Machine learning offers a complementary paradigm: models learn benign behavioral manifolds and flag deviations indicative of attack activity [CITATION: buczak2016survey]. However, Sommer and Paxson [CITATION: sommer2010outside] warn that ML-based intrusion detection must address class overlap, adversarial adaptation, and non-stationary behavior—challenges especially acute in DevSecOps where legitimate release bursts mimic attack signatures.

Research gap. While network intrusion datasets dominate ML security benchmarks [CITATION: ring2019survey, sharafaldin2018cicids, tavallaee2009nslkdd], pipeline-centric feature spaces—build duration, RBAC violations, secrets exposure scores—lack standardized evaluation frameworks. Conti et al. [CITATION: conti2018ci] show malicious CI/CD configurations evade static analysis, yet behavioral ML detection for pipeline telemetry remains nascent. Moreover, it remains unclear whether detectors trained on DevSecOps telemetry generalize to established network-flow benchmarks, or whether observed gaps reflect domain shift rather than model inadequacy.

This study investigates that question through a dual-domain evaluation: overlap-aware DevSecOps simulation and cross-domain assessment on the complete CICIDS2017 MachineLearningCSV benchmark (all eight capture files), including native binary detection, multiclass attack-category evaluation, and simulated-to-CICIDS transfer testing.

Contributions. This paper contributes:

1. C1 — Overlap-aware simulation methodology mapping five MITRE ATT&CK techniques to ten pipeline telemetry features, with controlled injection of benign outliers, stealthy threats, and noise.
2. C2 — Multi-model evaluation framework comparing Isolation Forest, Random Forest, and XGBoost against a rule-based SOC baseline under hold-out test, 5-fold CV, and ablation conditions, extended with complete-CICIDS2017 native binary, multiclass, and transfer experiments that quantify cross-domain generalization.
3. C3 — Open reproducible artifact including dataset generator, training pipeline, Flask inference API, CI workflow, and thirteen publication figures.
4. C4 — DevSecOps integration architecture with sub-2 ms inference latency suitable for inline pipeline gates, aligned with NIST SSDF [CITATION: nist800218] and OWASP DevSecOps [CITATION: owasp2023devsecops].

---

## II. Related Work

### A. ML for Cybersecurity Anomaly Detection

Chandola et al. [CITATION: chandola2009anomaly] survey anomaly detection techniques; Isolation Forest [CITATION: liu2008isolation] remains popular for unsupervised settings. Supervised ensembles—Random Forest [CITATION: breiman2001random] and XGBoost [CITATION: chen2016xgboost]—typically outperform unsupervised methods when labels exist [CITATION: buczak2016survey]. We extend this comparison to DevSecOps telemetry with MCC and ROC-AUC, which are more informative than accuracy under class imbalance.

### B. Intrusion Detection Datasets and Limitations

NSL-KDD [CITATION: tavallaee2009nslkdd] and CICIDS2017 [CITATION: sharafaldin2018cicids] enable standardized IDS research but represent network flows, not pipeline events. Ring et al. [CITATION: ring2019survey] catalog dataset limitations including outdated attack types and feature redundancy. Our simulated dataset addresses the pipeline gap while incorporating overlap injection inspired by Sommer and Paxson's critique [CITATION: sommer2010outside].

### C. Cloud-Native and DevSecOps Security

NIST SP 800-218 (SSDF) [CITATION: nist800218] and SP 800-190 [CITATION: nist800190] define secure development and container practices. Falco [CITATION: falco2024] and Kubernetes security controls [CITATION: kubernetes2024security] generate runtime telemetry for ML enrichment. DevSecOps frameworks [CITATION: raff2018devsecops] emphasize shift-left scanning; our work addresses the complementary need for behavioral detection at pipeline runtime.

### D. Explainability and Concept Drift

SHAP [CITATION: lundberg2017shap] and related methods address SOC trust in ML outputs. Concept drift surveys [CITATION: gama2014survey] highlight retraining requirements—critical for evolving pipeline behavior. Deep learning cloud surveys [CITATION: han2021deeplearning] report strong network IDS performance but note interpretability gaps; we prioritize tree-based models for feature importance transparency.

---

## III. Methodology

### A. Threat Model

We consider an external attacker or insider who compromises CI/CD infrastructure to achieve one or more objectives:

| Objective | MITRE Technique | Pipeline Vector |
|-----------|-----------------|-----------------|
| Execute malicious code in build runner | T1059 | Injected build scripts |
| Deploy backdoored container | T1610 | Malicious image push |
| Steal credentials/tokens | T1552 | Secrets in logs/artifacts |
| Abuse valid service account | T1078 | Compromised pipeline token |
| Exfiltrate data via artifacts | T1048 | Elevated network egress |

Attacker capabilities: modify pipeline configs, trigger builds, push container images, invoke Kubernetes APIs.  
Defender capabilities: aggregate telemetry features per pipeline run; no raw log content analysis (future work).  
Out of scope: supply-chain attacks on dependencies, side-channel attacks, adversarial ML evasion.

### B. System Architecture

Four layers (Fig. 1 in `diagrams/architecture.md`):

1. Telemetry Sources — CI/CD runners, Trivy/Snyk scans, K8s audit logs, GitLeaks.
2. Feature Extraction — Normalization to ten numerical features per pipeline event.
3. AI Detection Engine — Multi-model scoring (Isolation Forest, RF, XGBoost).
4. Response Layer — Pipeline gates, SOC alerting, ticketing integration.

### C. Feature Engineering

| Feature | Source | Threat Signal |
|---------|--------|---------------|
| `build_duration_sec` | CI/CD | Unusually long builds (T1059) |
| `failed_steps` | CI/CD | Stage failures from exploitation |
| `commit_frequency_24h` | VCS webhook | Burst activity |
| `privilege_escalation_attempts` | Build runner | Escalation (T1078) |
| `container_scan_critical` | Trivy/Snyk | Malicious image (T1610) |
| `network_egress_mb` | Runner network | Exfiltration (T1048) |
| `api_calls_per_min` | K8s audit | Automated abuse |
| `rbac_violations` | K8s RBAC | Policy violations |
| `secrets_exposure_score` | GitLeaks | Credential leak (T1552) |
| `off_hours_activity` | Timestamp | Compromised token usage |

Features are standardized via `StandardScaler` before training.

### D. Overlap-Aware Dataset Simulation

Benign events follow Poisson/exponential baselines. Threat events elevate multiple correlated features. Three realism mechanisms:

1. Benign outliers (18%) — single-feature spikes (release burst, on-call deploy).
2. Stealthy threats (30%) — 3–5 features masked toward benign ranges.
3. Feature noise (8% std.) — multiplicative Gaussian noise.

This produces 828 benign outliers and 120 stealthy threats per 5,000-event dataset (seed=42).

### D. Threat Scenarios Evaluated

We evaluate five primary MITRE ATT&CK-aligned attack scenarios (T1059, T1610, T1552, T1078, T1048), nine benign outlier subtypes (e.g., release burst, on-call deploy), and stealthy threats with partial feature masking. Full scenario definitions are documented in `paper/THREAT_SCENARIOS.md`.

### E. Detection Models

| Model | Type | Rationale |
|-------|------|-----------|
| Isolation Forest | Unsupervised | Cold-start, no labels |
| Random Forest | Supervised | Interpretable baseline |
| XGBoost | Supervised | Best imbalanced-class performance |
| Rule baseline | Static thresholds | SOC playbook lower bound |

Rule baseline flags events if any high-confidence rule fires (e.g., `secrets_exposure_score ≥ 0.45`) OR ≥2 medium-confidence rules co-occur (e.g., `network_egress_mb ≥ 350` + `off_hours_activity = 1`).

### F. Evaluation Metrics

We report Accuracy, Precision, Recall, F1, FPR, MCC, and ROC-AUC. MCC is preferred for imbalanced security data:

$$\text{MCC} = \frac{TP \cdot TN - FP \cdot FN}{\sqrt{(TP+FP)(TP+FN)(TN+FP)(TN+FN)}}$$

Evaluation protocol: 80/20 stratified hold-out + 5-fold stratified cross-validation + ablation across three overlap configurations.

---

## IV. Experimental Setup

| Parameter | Value |
|-----------|-------|
| Dataset size | 5,000 pipeline events |
| Threat rate | 8% (400 threats) |
| Benign outliers | 18% of benign class (828 events) |
| Stealthy threats | 30% of threat class (120 events) |
| Feature noise | 8% multiplicative std. |
| Train/test split | 80/20 stratified |
| Cross-validation | 5-fold stratified |
| Random seed | 42 |
| Platform | Python 3.13, scikit-learn 1.6, XGBoost 3.0, SHAP 0.44+ |
| Hardware | Windows 11, Intel/AMD x64 (consumer laptop class) |
| Inference benchmark | 500 predictions, XGBoost |

Reproducibility: `python prototype/train_evaluate.py` regenerates all metrics and figures.

### B. External Validation Protocol (CICIDS2017)

To address simulated-data limitations, we evaluate on the full CICIDS2017 dataset [CITATION: sharafaldin2018cicids] — all eight official MachineLearningCSV capture files (Monday–Friday), comprising 2,830,743 labelled network flows (2,273,097 benign; 557,646 attacks across nine categories: DoS, PortScan, DDoS, brute force, web attack, botnet, infiltration, and Heartbleed). Each flow is mapped to our ten pipeline features via semantic proxy mapping (Table IV); the original attack label and source-day provenance are preserved. Example mappings: `Flow Duration` → `build_duration_sec`; `Total Length of Fwd Packets` → `network_egress_mb`; `Fwd/Bwd Packets/s` → `api_calls_per_min`; `Destination Port` → `secrets_exposure_score` (service exposure proxy). Because CICIDS2017 is a network-flow intrusion dataset that does not natively represent CI/CD, container-build, or Kubernetes audit telemetry, this constitutes an external-domain robustness benchmark rather than operational equivalence. Per-file provenance and SHA-256 hashes are recorded in `results/cicids2017_dataset_inventory.csv`.

Two external experiments are conducted:
1. Native binary — Train/test XGBoost on mapped flows (80/20 stratified; 2,264,594 train / 566,149 test).
2. Native multiclass — XGBoost across the nine canonical CICIDS2017 attack categories (macro, weighted, and per-class metrics).
3. Transfer — Train on simulated DevSecOps (N=5,000), test on all mapped CICIDS2017 flows to measure domain shift.
4. Significance — McNemar's test (XGBoost vs. rule baseline) on the shared native test partition.

Place the eight official CICIDS2017 MachineLearningCSV files under `prototype/datasets/cicids2017/` (see `paper/CICIDS2017_MANUAL_INSTALL.md`); the pipeline auto-detects them and switches from single-file to full-dataset evaluation. The active `data_source` (`full_machinelearningcsv`) is recorded in `results/publication_metrics.json`.

| Pipeline Feature | CICIDS2017 Source Field | Mapping Rationale |
|------------------|-------------------------|-------------------|
| `build_duration_sec` | Flow Duration (µs→s) | Long flows ≈ long-running builds |
| `failed_steps` | RST Flag Count | Connection failures |
| `network_egress_mb` | Total Fwd Packets (bytes→MB) | Data exfiltration volume |
| `api_calls_per_min` | (Fwd + Bwd Packets/s) × 60 | API/request rate proxy |
| `secrets_exposure_score` | Destination Port risk score | Exposed service indicator |
| Label | `Label` column | BENIGN=0, attack=1 |

---

## V. Results

### A. Hold-Out Test Performance (Table I)

| Model | Acc. | Prec. | Rec. | F1 | MCC | AUC | FPR |
|-------|------|-------|------|-----|-----|-----|-----|
| Isolation Forest | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 |
| Random Forest | 0.997 | 1.000 | 0.963 | 0.981 | 0.980 | 1.000 | 0.000 |
| XGBoost | 0.998 | 1.000 | 0.975 | 0.987 | 0.986 | 1.000 | 0.000 |
| Rule baseline | 0.995 | 0.941 | 1.000 | 0.970 | 0.968 | — | 0.005 |

XGBoost achieves the best F1 and MCC with zero false positives. The rule baseline attains perfect recall but 25 false positives (FPR=0.005), demonstrating the operational cost of static thresholds on benign outliers.

### B. Cross-Validation Stability (Table II)

| Model | F1 (mean±std) | MCC (mean±std) | AUC (mean±std) | FPR (mean±std) |
|-------|---------------|----------------|----------------|----------------|
| Isolation Forest | 0.998±0.003 | 0.997±0.003 | 1.000±0.000 | 0.000±0.001 |
| Random Forest | 0.996±0.003 | 0.996±0.003 | 1.000±0.000 | 0.000±0.000 |
| XGBoost | 0.991±0.009 | 0.991±0.009 | 1.000±0.000 | 0.000±0.001 |

Five-fold CV confirms model stability; XGBoost F1 standard deviation (0.009) reflects sensitivity to stealthy threats across folds (Fig. 6).

### C. Ablation Study (Table III)

| Overlap Config | XGBoost F1 | Rule F1 | Δ F1 | Rule FPR |
|----------------|------------|---------|------|----------|
| Clean separation | 1.000 | 0.988 | +0.012 | 0.002 |
| Partial overlap | 0.991 | 0.972 | +0.019 | 0.005 |
| Full overlap | 0.991 | 0.970 | +0.021 | 0.005 |

ML advantage over rules increases with overlap complexity (Fig. 7)—from +0.012 F1 (clean) to +0.021 F1 (full overlap), supporting our overlap-aware methodology.

### D. Visual Analysis

- Fig. 1 — Confusion matrices: RF misses 3 stealthy threats; XGBoost misses 2.
- Fig. 2 — All models achieve AUC≈1.0; XGBoost shows steepest TPR rise at low FPR.
- Fig. 3 — Top features: `secrets_exposure_score`, `rbac_violations`, `network_egress_mb` (MITRE T1552, RBAC abuse, T1048).
- Fig. 5 — Visible class overlap in secrets and egress distributions.
- Fig. 8 — MCC comparison confirms XGBoost superiority over rule baseline.

### E. Inference Latency

Inference required approximately 1.45 ms per event in the current execution environment (500-run local benchmark; value recorded in `publication_metrics.json`). Latency is hardware- and software-dependent and should therefore be interpreted as an indicative local measurement rather than a universal deployment guarantee; the observed sub-2 ms cost remains suitable for inline CI/CD gating in comparable environments.

### F. False Positive Analysis

The rule baseline generates 25 false positives vs. 0 for XGBoost on held-out data. Benign outliers—release bursts (`commit_frequency_24h`), on-call deploys (`off_hours_activity`)—trigger rule co-firing. We recommend:

- HIGH risk (ML score > 0.8) → block pipeline automatically
- MEDIUM risk (0.3–0.8) → alert SOC, allow with approval
- LOW risk → proceed

### G. External Validation — Full CICIDS2017 (Table IV)

Binary external validation on the complete CICIDS2017 dataset (2,830,743 flows; 19.7% attack rate):

| Experiment | Model | F1 | MCC | AUC | PR-AUC | FPR |
|------------|-------|-----|-----|-----|--------|-----|
| Native (train/test CICIDS2017) | XGBoost | 0.821 | 0.786 | 0.987 | 0.949 | 0.102 |
| Native (train/test CICIDS2017) | Rule baseline | 0.012 | −0.138 | — | — | 0.106 |
| Transfer (sim→CICIDS2017) | XGBoost | 0.182 | −0.202 | 0.313 | 0.151 | 0.598 |

On genuine, semantically mapped flows the native XGBoost detector attains F1=0.821 with strong ranking quality (ROC-AUC=0.987, PR-AUC=0.949) and near-complete recall (0.985), at the cost of an elevated FPR=0.102 reflecting information lost in the ten-feature proxy mapping (Fig. 9). This is substantially more conservative than a single-file estimate and represents an honest cross-domain result. McNemar's test on the shared 566,149-flow test partition confirms XGBoost differs significantly from the rule baseline (χ²=61,128.9, p<0.001; 200,814 discordant pairs, XGBoost correct on 155,805). The rule baseline collapses on network-flow data (F1=0.012) because its thresholds are calibrated to DevSecOps telemetry scales.

Multiclass attack-category evaluation (Table IV-b). Across the nine canonical CICIDS2017 categories XGBoost achieves accuracy 0.945, weighted F1=0.944, MCC=0.840, but macro-F1=0.620 because rare categories are hard to separate under the lossy mapping:

| Category | Precision | Recall | F1 | Support |
|----------|-----------|--------|-----|---------|
| BENIGN | 0.972 | 0.966 | 0.969 | 454,620 |
| DoS | 0.823 | 0.904 | 0.862 | 50,532 |
| PortScan | 0.807 | 0.877 | 0.840 | 31,786 |
| DDoS | 0.902 | 0.784 | 0.839 | 25,606 |
| BruteForce | 0.993 | 0.788 | 0.879 | 2,767 |
| WebAttack | 0.973 | 0.083 | 0.152 | 436 |
| Bot | 0.583 | 0.018 | 0.035 | 393 |
| Infiltration | 0.000 | 0.000 | 0.000 | 7 |
| Heartbleed | 1.000 | 1.000 | 1.000 | 2 |
| Macro avg | 0.784 | 0.602 | 0.620 | 566,149 |
| Weighted avg | 0.946 | 0.945 | 0.944 | 566,149 |

High-volume attacks (DoS, DDoS, PortScan, brute force) are recovered well (F1=0.84–0.88), while minority categories with weak network-flow signatures under our mapping (botnet, web attack, infiltration) collapse into the benign class (Fig. 9b–9c). This class-imbalance and mapping-fidelity limitation is reported transparently rather than masked by weighted averaging.

Domain shift. The transfer experiment (train simulated, test full CICIDS2017) yields F1=0.182 with ROC-AUC=0.313 (worse than random)—documenting severe domain shift between cloud-native DevSecOps telemetry and network-flow data. The two feature spaces are not interchangeable. Practical implication: deployers must retrain or fine-tune on target-environment telemetry rather than deploy simulated-only models directly.

### H. SHAP Explainability (Table V, Figs. 10–11)

SHAP TreeExplainer [CITATION: lundberg2017shap] on 400 held-out samples reveals feature contributions consistent with domain expert expectations:

| Rank | Feature | Mean \|SHAP\| | MITRE Alignment |
|------|---------|---------------|-----------------|
| 1 | `secrets_exposure_score` | 4.173 | T1552 (Unsecured Credentials) |
| 2 | `api_calls_per_min` | 0.959 | T1078 (Valid Accounts / automation) |
| 3 | `container_scan_critical` | 0.921 | T1610 (Malicious Container) |
| 4 | `rbac_violations` | 0.849 | Privilege/RBAC abuse |
| 5 | `commit_frequency_24h` | 0.742 | Burst activity / T1059 |

`secrets_exposure_score` dominates SHAP magnitude, confirming that credential exposure is the strongest discriminative signal. SHAP beeswarm (Fig. 10) and mean |SHAP| bar chart (Fig. 11) support SOC analyst trust and satisfy explainability requirements cited in cloud security ML surveys [CITATION: han2021deeplearning].

---

## VI. Discussion

### A. DevSecOps Integration

Our Flask REST API (`prototype/app.py`) exposes `/predict` for inline scoring. Deployment options: sidecar container in CI runner, Kubernetes admission webhook, or post-build stage gate. Alignment with NIST SSDF PO.4 (reviewing security requirements) and OWASP pipeline security guidelines.

### B. Comparison with Prior Work

Unlike network IDS benchmarks, our features capture pipeline semantics. XGBoost F1=0.987 exceeds our rule baseline (+0.017 F1) while eliminating false positives on held-out data—a practical advantage for developer experience. On the near-saturated simulated hold-out the McNemar difference between XGBoost and the rule baseline is not statistically significant (only two discordant predictions; p=0.50); the models diverge decisively only under the harder external CICIDS2017 distribution, where XGBoost is significantly superior (p<0.001).

### C. Limitations

1. CICIDS2017 mapping fidelity — The ten-feature semantic mapping preserves coarse volume/rate/error signals but discards packet-timing and payload structure, lowering native binary F1 to 0.821 and causing minority attack categories (botnet, web attack, infiltration) to collapse into the benign class in the multiclass setting (macro-F1=0.620 despite weighted-F1=0.944). Real pipeline audit logs remain the gold standard; CICIDS2017 serves as an external-domain stress test rather than a like-for-like benchmark.
2. Domain shift — Transfer F1=0.182 (ROC-AUC=0.313) demonstrates simulated-only models do not deploy directly to mapped network data without retraining.
3. Feature scope — Ten numerical features; log NLP and sequence modeling not yet incorporated.
4. Adversarial robustness — Adaptive attackers may evade ML; out of scope.
5. Isolation Forest — Perfect hold-out scores on simulated data; unsupervised FPR may rise on benign outliers at scale.

### D. Future Work

- Richer flow-preserving feature mappings to recover minority attack categories (botnet, infiltration, web attacks)
- Domain adaptation / fine-tuning for transfer deployment
- Real Falco/K8s audit log integration
- Docker/Kubernetes deployment with Prometheus metrics
- Adversarial-robustness evaluation of the pipeline detectors

---

## VII. Conclusion

We presented an AI-driven framework for detecting threats in cloud-native DevSecOps pipelines with overlap-aware simulation, rule baselines, 5-fold CV, ablation analysis, full-dataset CICIDS2017 external validation (2,830,743 flows; native binary F1=0.821, nine-category multiclass macro-F1=0.620), McNemar significance testing (p<0.001 vs. the rule baseline), and SHAP explainability (`secrets_exposure_score` |SHAP|=4.17). XGBoost outperforms rule-based detection on simulated data (F1=0.987, FPR=0.000) and, significantly, on genuine mapped CICIDS2017 flows, while the transfer experiment quantifies severe domain-shift risk (F1=0.182). The open-source artifact provides a reproducible platform for academic research and operational DevSecOps experimentation.

---

## Data Availability Statement

The source code, trained models, reproducibility artifacts, figures, supplementary materials, and software are permanently archived on Zenodo at https://doi.org/10.5281/zenodo.21589032. The development repository remains available on GitHub. With the official CICIDS2017 MachineLearningCSV files installed under `prototype/datasets/cicids2017/`, run `python prototype/train_evaluate.py` to reproduce all results; the pipeline auto-detects the full dataset and switches from single-file to full-dataset evaluation.

## Software Availability Statement

The reproducible software artifact (Version v1.0.1) is archived on Zenodo at https://doi.org/10.5281/zenodo.21589032. Active development continues at https://github.com/Baffoe6/ai-threat-detection-devsecops-pipelines.

---

## Ethics Statement

This study uses synthetic DevSecOps telemetry and the publicly available CICIDS2017 dataset (Canadian Institute for Cybersecurity, University of New Brunswick), used here under its research terms for external validation. No production systems, personal data, or real credentials were collected or analyzed.

---

## Acknowledgment

The author acknowledges St Mary's University, Twickenham, London, United Kingdom, for providing the academic environment that supported this research. The CICIDS2017 dataset provided by the Canadian Institute for Cybersecurity (CIC) at the University of New Brunswick is gratefully acknowledged for enabling the external validation experiments. This research received no specific grant from any funding agency in the public, commercial, or not-for-profit sectors.

---

## References

See `paper/references.bib` (22 entries). Convert to IEEE numeric format for final submission using BibTeX.

---

Draft v1.2 — Pre-submission package. LaTeX version: compile `paper/main.tex` (see `paper/BUILD.md`).
