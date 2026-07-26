# Reproducibility Checklist (For Reviewers)

Project: AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark  
Author: Lord Kingsley Baffoe, St Mary's University  
ORCID: https://orcid.org/0009-0001-2613-2875  
Zenodo DOI: https://doi.org/10.5281/zenodo.21589032  
GitHub: https://github.com/Baffoe6/ai-threat-detection-devsecops-pipelines  
Release: v1.0.1 – Zenodo Metadata Update  
Authorship: Independent research confirmed. No supervisor acknowledgment is applicable.

---

## Quick Reproduction (Single Command)

```bash
pip install -r requirements.txt
python prototype/train_evaluate.py
```

Expected runtime: 1–3 minutes on a modern laptop (excluding CICIDS2017 download).

Last local regeneration: 2026-07-25 — exit 0; `artifact_verification` PASS; `data_source` = `full_machinelearningcsv` (genuine full CICIDS2017). Full log: `results/cicids2017_real_validation_log.txt`.

Genuine CICIDS2017 full-dataset validation: PASS — all eight official MachineLearningCSV files (2,830,743 flows) detected, mapped, and evaluated. Native binary F1=0.821, multiclass macro-F1=0.620, transfer F1=0.182, McNemar p<0.001. See `paper/CICIDS2017_FEATURE_MAPPING.md`, `results/cicids2017_dataset_inventory.csv`, and `results/significance_tests.json`.

---

## Reviewer Verification Steps

### 1. Environment

| Item | Expected |
|------|----------|
| Python | 3.10+ (tested on 3.13) |
| OS | Windows 10/11, Linux, macOS |
| Key packages | scikit-learn, xgboost, shap, pandas, matplotlib |

### 2. Single-Pipeline Integrity

All results MUST be produced in one run of `train_evaluate.py`:

1. Generate simulated dataset (seed=42)  
2. Train models → save `prototype/models/threat_detector.joblib`  
3. Evaluate hold-out, CV, ablation, CICIDS2017, SHAP  
4. Write `results/publication_metrics.json`  
5. Generate 13 figures in `paper/figures/`  
6. Run artifact verification (`artifact_verification.status` = PASS)

Verify:

```bash
python prototype/verify_artifacts.py
```

Expected output: `"status": "PASS"`.

### 3. Key Output Files

| File | Purpose |
|------|---------|
| `results/publication_metrics.json` | All tables for the paper |
| `results/evaluation_metrics.json` | Hold-out metrics only |
| `results/shap_analysis.json` | SHAP rankings |
| `results/artifact_verification.json` | Timestamp consistency check |
| `prototype/datasets/cicids2017_metadata.json` | CICIDS2017 data provenance |

### 4. Random Seed & Determinism

- Global seed: 42 (`prototype/config.py`)  
- Stratified 80/20 split and 5-fold CV use fixed seeds  
- Minor floating-point variance may occur across platforms (<0.01 F1)

### 5. CICIDS2017 External Validation

Three supported data sources (recorded in `publication_metrics.json` → `external_validation_cicids2017.data_source`):

| Source | Description |
|--------|-------------|
| `full_machinelearningcsv` | Active — all 8 official MachineLearningCSV files (2,830,743 flows); auto-detected |
| `manual_install` | Single researcher-placed CSV (see `paper/CICIDS2017_MANUAL_INSTALL.md`) |
| `unb_download` | Auto-download from UNB ISCX mirror (single file) |
| `statistical_fallback` | Offline/CI fallback (DDoS-like distributions) — NOT genuine external validation |

Current status: `full_machinelearningcsv` (genuine full dataset). The pipeline auto-detects the eight files under `prototype/datasets/cicids2017/` and switches to full-dataset evaluation. Provenance/hashes: `results/cicids2017_dataset_inventory.csv`.

### 6. Hyperparameters

All documented in `prototype/config.py`:

- `N_SAMPLES=5000`, `ANOMALY_RATIO=0.08`  
- Overlap: 18% benign outliers, 30% stealthy threats, 8% noise  
- XGBoost: 150 trees, max_depth=6, scale_pos_weight=10  

### 7. CI Validation

GitHub Actions workflow `.github/workflows/ci.yml` runs the full pipeline on Python 3.11 and 3.12.

---

## What We Do NOT Claim

- Results on raw CICIDS2017 features without mapping  
- Production deployment on live enterprise pipelines  
- Adversarial robustness against adaptive evasion  

---

## Contact

Lord Kingsley Baffoe — 2416509@live.stmarys.ac.uk  
ORCID: https://orcid.org/0009-0001-2613-2875  
Zenodo: https://doi.org/10.5281/zenodo.21589032

---

## Archival Status

- [x] GitHub Release published (v1.0.1 – Zenodo Metadata Update)
- [x] Zenodo DOI assigned: https://doi.org/10.5281/zenodo.21589032
- [x] Software archived on Zenodo
- [x] Camera-ready repository synchronized with archival metadata
