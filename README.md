# AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines

Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

IEEE-style research prototype for machine learning threat detection in cloud-native DevSecOps CI/CD pipelines, with cross-domain evaluation on the complete CICIDS2017 MachineLearningCSV benchmark (2,830,743 flows).

The pipeline generates overlap-aware DevSecOps telemetry, trains Isolation Forest, Random Forest, and XGBoost, compares against a rule-based SOC baseline, runs native CICIDS binary and multiclass validation plus transfer testing, and exposes a Flask REST API for inline scoring.

---

## Highlights

| Item | Detail |
|------|--------|
| Simulated hold-out (XGBoost) | F1 = 0.987, MCC = 0.986, FPR = 0.000 |
| 5-fold CV (XGBoost) | F1 = 0.991 ± 0.009 |
| CICIDS2017 native binary | F1 = 0.821, ROC-AUC = 0.987, PR-AUC = 0.949 |
| CICIDS2017 multiclass (9 classes) | macro-F1 = 0.620, weighted-F1 = 0.944 |
| Transfer (sim → CICIDS) | F1 = 0.182 (domain shift) |
| McNemar (XGBoost vs rule on CICIDS) | p < 0.001 |
| Top SHAP feature | `secrets_exposure_score` (mean \|SHAP\| = 4.17) |
| Inference | ~1.45 ms/event (local indicative measurement) |

Manuscript: `paper/main.tex` → `paper/main.pdf` (camera-ready layout).

---

## Repository layout

```
.
├── paper/                 IEEE manuscript, figures, and guides
│   ├── main.tex / main.pdf
│   ├── references.bib
│   ├── draft.md
│   ├── figures/
│   ├── BUILD.md
│   ├── CAMERA_READY_LAYOUT_REPORT.md
│   ├── CICIDS2017_FEATURE_MAPPING.md
│   ├── CICIDS2017_MANUAL_INSTALL.md
│   ├── REPRODUCIBILITY_CHECKLIST.md
│   ├── SUBMISSION_GUIDE.md
│   └── THREAT_SCENARIOS.md
├── prototype/             Experiment code and API
│   ├── train_evaluate.py  End-to-end runner
│   ├── cicids_adapter.py  CICIDS2017 → pipeline features
│   ├── app.py             Flask /predict API
│   ├── datasets/
│   ├── models/
│   └── logs/
├── results/               Publication metrics (JSON/CSV)
├── notebooks/             EDA notebook
├── diagrams/              Architecture (Mermaid)
├── .github/workflows/     CI
├── requirements.txt
├── CITATION.cff
└── README.md
```

---

## Quick start

### 1. Environment

```bash
git clone https://github.com/Baffoe6/ai-threat-detection-devsecops-pipelines.git
cd ai-threat-detection-devsecops-pipelines

python -m venv venv
# Windows
venv\Scripts\activate
# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Run the full experiment

```bash
python prototype/train_evaluate.py
```

This single command:

1. Generates 5,000 simulated pipeline events (~8% threat rate, with overlap injection)
2. Trains Isolation Forest, Random Forest, and XGBoost
3. Evaluates Accuracy, Precision, Recall, F1, MCC, AUC, and FPR
4. Writes metrics under `results/` and models under `prototype/models/`
5. Regenerates figures under `paper/figures/`
6. Auto-runs full CICIDS2017 evaluation when the eight MachineLearningCSV files are present

### 3. Optional: EDA and API

```bash
jupyter notebook notebooks/01_eda_devsecops_threats.ipynb
```

```bash
python prototype/app.py
```

Health check:

```bash
curl http://localhost:5000/health
```

Example prediction:

```bash
curl -X POST http://localhost:5000/predict \
  -H "Content-Type: application/json" \
  -d "{
    \"build_duration_sec\": 2400,
    \"failed_steps\": 5,
    \"commit_frequency_24h\": 45,
    \"privilege_escalation_attempts\": 3,
    \"container_scan_critical\": 7,
    \"network_egress_mb\": 850.0,
    \"api_calls_per_min\": 250,
    \"rbac_violations\": 4,
    \"secrets_exposure_score\": 0.85,
    \"off_hours_activity\": 1
  }"
```

---

## Pipeline features

| Feature | Source | Threat signal |
|---------|--------|---------------|
| `build_duration_sec` | CI/CD | Unusually long builds (T1059) |
| `failed_steps` | CI/CD | Stage failures |
| `commit_frequency_24h` | VCS | Burst activity |
| `privilege_escalation_attempts` | Runner | Escalation (T1078) |
| `container_scan_critical` | Scanner | Malicious image (T1610) |
| `network_egress_mb` | Network | Exfiltration (T1048) |
| `api_calls_per_min` | K8s audit | Automated abuse |
| `rbac_violations` | K8s RBAC | Policy violations |
| `secrets_exposure_score` | GitLeaks | Credential leak (T1552) |
| `off_hours_activity` | Timestamp | Compromised token |

Full CICIDS2017 proxy mapping: `paper/CICIDS2017_FEATURE_MAPPING.md`.

---

## Models

| Model | Type | Role |
|-------|------|------|
| Isolation Forest | Unsupervised | Cold-start / unknown anomalies |
| Random Forest | Supervised | Interpretable baseline |
| XGBoost | Supervised | Primary detector (best F1/MCC) |
| Rule baseline | Static thresholds | SOC playbook lower bound |

---

## CICIDS2017 external validation

Install the eight official MachineLearningCSV files under `prototype/datasets/cicids2017/` (see `paper/CICIDS2017_MANUAL_INSTALL.md`). The runner detects them (`data_source=full_machinelearningcsv`) and switches from single-file to full-dataset evaluation.

```bash
python prototype/cicids_inventory.py
python prototype/train_evaluate.py
```

---

## Compile the paper

```bash
cd paper
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

Details: `paper/BUILD.md`. Layout status: `paper/CAMERA_READY_LAYOUT_REPORT.md`. Reviewer checklist: `paper/REPRODUCIBILITY_CHECKLIST.md`.

---

## Status

Completed:

- Overlap-aware simulation and multi-model training
- Rule baseline, CV, ablation, SHAP explainability
- Thirteen publication figures + camera-ready IEEE LaTeX/PDF
- Genuine full CICIDS2017 binary, multiclass, transfer, and McNemar evaluation
- Flask API, CI workflow, CITATION.cff / Zenodo metadata

Future work:

- Real Falco / Kubernetes audit-log integration
- Docker packaging and Kubernetes deployment manifests

---

## Citation

Repository metadata updated for Zenodo archival and DOI registration.

```bibtex
@article{baffoe2026aiddp,
  title={AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark},
  author={Baffoe, Lord Kingsley},
  journal={In preparation},
  year={2026},
  note={https://github.com/Baffoe6/ai-threat-detection-devsecops-pipelines}
}
```

Also see [`CITATION.cff`](CITATION.cff) and [`.zenodo.json`](.zenodo.json).

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Author

Lord Kingsley Baffoe  
School of Computing and Engineering  
St Mary's University, Twickenham, London, UK  

- ORCID: [0009-0001-2613-2875](https://orcid.org/0009-0001-2613-2875)  
- Email: 2416509@live.stmarys.ac.uk | lkbaffoe@ipaygo.co.za  
- GitHub: [Baffoe6/ai-threat-detection-devsecops-pipelines](https://github.com/Baffoe6/ai-threat-detection-devsecops-pipelines)
