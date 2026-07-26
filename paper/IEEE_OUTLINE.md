# IEEE Conference Paper Outline

Title: AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark  
Author: Lord Kingsley Baffoe  
Affiliation: St Mary's University, Twickenham, London, UK  
Email: 2416509@live.stmarys.ac.uk | lkbaffoe@ipaygo.co.za  
Repository: https://github.com/Baffoe6/ai-threat-detection-devsecops-pipelines  
Zenodo DOI: https://doi.org/10.5281/zenodo.21589032  
Release: v1.0.1

   

## Abstract (150–250 words)

- Problem: DevSecOps telemetry volume vs. rule-based detection limits  
- Gap: Pipeline-centric ML detection underexplored vs. NSL-KDD/CICIDS2017  
- Method: Ten features, MITRE ATT&CK alignment, overlap-aware simulation, 3 ML models + rule baseline  
- Results: XGBoost F1=0.987 (simulated), CV F1=0.991±0.009, genuine full CICIDS2017 native binary F1=0.821 / multiclass macro-F1=0.620, McNemar p<0.001, SHAP top feature `secrets_exposure_score`  
- Impact: Reproducible artifact, ~1.45 ms inference, domain shift documented (transfer F1=0.182)

Index Terms: DevSecOps, threat detection, machine learning, MITRE ATT&CK, XGBoost, explainability

   

## I. Introduction (~1.5 pages)

- Cloud-native delivery velocity and expanded attack surface  
- ML complement to static rules [refs: buczak2016survey, sommer2010outside]  
- Research gap: network IDS datasets dominate; pipeline telemetry lacks benchmarks  
- Contributions C1–C4 (simulation, evaluation framework, artifact, integration)  
- Paper organization paragraph  

Figure placement: None  

   

## II. Related Work (~1.5 pages)

### II A. ML for Cybersecurity Anomaly Detection  
### II B. Intrusion Detection Datasets and Limitations  
### II C. Cloud-Native and DevSecOps Security  
### II D. Explainability and Concept Drift  

Figure placement: None  

   

## III. Methodology (~2.5 pages)

### III A. Threat Model  
- Attacker/defender capabilities, scope (see `paper/THREAT_SCENARIOS.md`)

### III B. System Architecture  
- Four-layer design (telemetry → features → ML → response)  
- Reference: `diagrams/architecture.md` (optional Fig. 0 for camera-ready if converted to PDF)

### III C. Feature Engineering  
- Table: 10 features, sources, MITRE mapping  

### III D. Threat Scenarios Evaluated  
- Five MITRE techniques + benign outliers + stealthy threats  
- Cross-reference: Section III D content from `paper/THREAT_SCENARIOS.md`

### III E. Overlap-Aware Dataset Simulation  
- Benign outliers 18%, stealthy 30%, noise 8%  

### III F. Detection Models  
- Isolation Forest, Random Forest, XGBoost, rule baseline  

### III G. Evaluation Metrics  
- Acc, Prec, Rec, F1, FPR, MCC, ROC-AUC  

Figure placement: None in Methodology (architecture diagram optional)

   

## IV. Experimental Setup (~1 page)

- Table: dataset size, splits, seed, platform, hardware  
- Reproducibility command: `python prototype/train_evaluate.py`  
- IV B. External Validation (CICIDS2017): mapping protocol, native + transfer experiments  
- CICIDS2017 data source documented in `publication_metrics.json`  

Figure placement: None  

   

## V. Results (~2.5 pages)

| Subsection | Content | Figure |
|------------|---------|--------|
| V A Hold-Out Test (Table I) | Simulated 80/20 metrics | — |
| V B Cross-Validation (Table II) | 5-fold mean±std | Fig. 6 `cv_results.png` |
| V C Ablation (Table III) | Overlap configs | Fig. 7 `ablation_study.png` |
| V D Visual Analysis | Confusion, ROC, importance | Fig. 1 `confusion_matrices.png`, Fig. 2 `roc_curves.png`, Fig. 3 `feature_importance.png`, Fig. 4 `model_comparison.png`, Fig. 5 `feature_distributions.png`, Fig. 8 `mcc_comparison.png` |
| V E Inference Latency | ~1.45 ms/event (local indicative) | — |
| V F False Positive Analysis | Rule vs ML FPR | — |
| V G External Validation CICIDS2017 (Table IV) | Native + transfer | Fig. 9 `cicids2017_validation.png` |
| V H SHAP Explainability (Table V) | Top 5 features | Fig. 10 `shap_summary.png`, Fig. 11 `shap_bar.png` |

### Recommended figure order in LaTeX

```latex
% Results section
\begin{figure}[t]\centering\includegraphics[width=\linewidth]{figures/confusion_matrices.png}\caption{...}\label{fig:confusion}\end{figure}
\begin{figure}[t]\centering\includegraphics[width=0.48\linewidth]{figures/roc_curves.png}\caption{...}\label{fig:roc}\end{figure}
% ... etc.
```

   

## VI. Discussion (~1 page)

- DevSecOps integration (Flask API, pipeline gates)  
- Comparison with prior IDS work  
- Limitations: CICIDS mapping, domain shift, simulated primary data  
- Future work  

Figure placement: None  

   

## VII. Conclusion (~0.5 page)

- Summary of contributions and headline metrics  
- Call for domain-adaptive deployment  

   

## Back Matter

- Data Availability Statement → Zenodo DOI https://doi.org/10.5281/zenodo.21589032 (GitHub development repo retained)  
- Software Availability Statement → Zenodo Version v1.0.1  
- Ethics Statement  
- Acknowledgment (St Mary's University academic environment, CICIDS2017 dataset, and no-specific-funding statement)  
- References (IEEE numeric from `references.bib`)

   

## Table Summary

| Table | Title | Section |
|-------|-------|---------|
| I | Hold-out test performance | V A |
| II | 5-fold cross-validation | V B |
| III | Ablation study | V C |
| IV | CICIDS2017 external validation | V G |
| V | SHAP feature rankings | V H |
| IV (mapping) | CICIDS2017 feature mapping | IV B |

   

Generated for IEEE SecDev / IEEE CSR submission preparation.
