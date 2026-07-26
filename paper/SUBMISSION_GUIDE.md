# Publication Submission Guide

Title: AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark

## Target Venues (Ranked by Fit)

### Tier 1 — Primary Targets (Conference)

| Venue | Deadline Pattern | Fit | Notes |
|-------|------------------|-----|-------|
| IEEE SecDev | Spring/Fall | Excellent | Secure development, DevSecOps alignment |
| IEEE CSR | Varies | Strong | Cybersecurity research, ML detection |
| ACSAC | ~June | Strong | Applied security, reproducible artifacts |
| IEEE TrustCom | Varies | Good | Cloud security, ML trust |

### Tier 2 — Workshop Papers (Faster Path)

| Venue | Fit |
|-------|-----|
| IEEE CloudNet workshops | Cloud-native security |
| RAID workshops | Intrusion detection |
| CCS/NDSS workshops on ML security | Needs stronger external validation |

### Tier 3 — Journal Extension

| Journal | Path |
|---------|------|
| Computers & Security | Extend with CICIDS2017 + real K8s logs |
| IEEE Access | Open access, faster review |
| Journal of Cloud Computing | Cloud-native focus |

   

## Before Submission Checklist

### Paper Quality
- [ ] Replace `[Your Name]` and affiliation in `draft.md` / `main.tex`
- [ ] Convert `[CITATION: key]` placeholders to IEEE numeric citations
- [ ] Proofread abstract — must contain specific numbers (F1, AUC, FPR)
- [ ] Ensure all 13 figures are referenced in the Results section
- [ ] Add hardware specs to Section IV (CPU, RAM, OS)
- [x] Acknowledgment finalized (institutional environment, CICIDS2017 dataset, and no-specific-funding statement)

### Experimental Rigor
- [ ] Run `python prototype/train_evaluate.py` on a clean environment
- [ ] Verify `results/publication_metrics.json` matches paper tables
- [ ] Confirm 5-fold CV standard deviations are reported
- [ ] Confirm the ablation-study table matches `ablation_study.png`

### Reproducibility (Artifact Evaluation)
- [x] GitHub repository public with tagged release `v1.0.1` – Zenodo Metadata Update
- [x] Zenodo DOI assigned: https://doi.org/10.5281/zenodo.21589032
- [x] Software archived on Zenodo
- [ ] README Quick Start verified on a fresh machine
- [ ] `requirements.txt` pinned versions for submission
- [x] Include `LICENSE` (MIT) and `CONTRIBUTING.md`
- [x] Add `CITATION.cff` for automatic citation

### Ethics & Data
- [x] Data Availability Statement included (Zenodo DOI + GitHub development repo; CICIDS2017 install guide)
- [x] Ethics statement included
- [x] No real credentials or production logs in repository

   

## Strengthening for Acceptance

### Current Strengths
- Novel domain focus (DevSecOps pipeline telemetry vs. network IDS)
- MITRE ATT&CK alignment
- Overlap-aware simulation methodology
- Multi-model comparison + rule baseline + ablation
- Open reproducible artifact with CI

### Reviewer Concerns to Pre-empt

| Likely Reviewer Comment | Response Strategy |
|-------------------------|-------------------|
| "Simulated data only" | Acknowledge in Limitations; cite ablation + planned CICIDS2017 validation |
| "Only 5,000 samples" | Note stratified CV; discuss scalability in Discussion |
| "No deep learning" | Frame as interpretability trade-off; RF/XGBoost preferred in SOC |
| "Perfect Isolation Forest scores" | Discuss unsupervised limitations on benign outliers |
| "Threat model unclear" | Section III A Threat Model addresses this |

### Recommended Additions Before Final Submission
1. External validation — even 1,000 labeled events from CICIDS2017 mapped to pipeline features
2. SHAP explainability — one figure for XGBoost (already cited in Related Work)
3. Statistical test — McNemar's test comparing XGBoost vs. rule baseline
4. Docker artifact — one command reproduction for artifact evaluators

   

## LaTeX Conversion

1. Copy content from `paper/draft.md` into `paper/main.tex`
2. Replace figure paths: `\includegraphics{figures/confusion_matrices.png}`
3. Compile: `pdflatex main.tex && bibtex main && pdflatex main.tex x2`
4. Use IEEEtran conference template (included)

   

## Abstract Formula (IEEE)

> [Problem context]. [Gap]. [Method — what you built]. [Evaluation — dataset size, models, metrics]. [Key result with numbers]. [Impact — DevSecOps integration, reproducibility].

Example opening sentence:
"Cloud native DevSecOps pipelines generate telemetry that exceeds rule based detection capacity..."

   

## Post-Acceptance

- [x] Archive on Zenodo with DOI (https://doi.org/10.5281/zenodo.21589032, Version v1.0.1)
- Submit artifact to ACM/IEEE artifact evaluation if available
- Write blog post / GitHub release notes for visibility
- LinkedIn / academic-network announcement with key F1/AUC numbers
