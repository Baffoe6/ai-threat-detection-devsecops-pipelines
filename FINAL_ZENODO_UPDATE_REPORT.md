# Final Zenodo Update Report

Project: AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark  
Author: Lord Kingsley Baffoe  
ORCID: https://orcid.org/0009-0001-2613-2875  
Date: 2026-07-26

---

## Integrity statement

No experiments, datasets, models, evaluation metrics, figures, tables, statistical analyses, or scientific conclusions were modified. This update only synchronizes repository metadata, citations, software archival information, and publication documentation with the official Zenodo release.

---

## 1. Files modified

| File | Change |
|------|--------|
| `README.md` | DOI / release badges; Data Availability; Software Citation; Reproducibility; Citation BibTeX |
| `CITATION.cff` | doi, version v1.0.1, url, preferred-citation type software / Zenodo publisher |
| `.zenodo.json` | doi, version, publication_date, keywords, notes |
| `paper/main.tex` | Data Availability + Software Availability (Zenodo DOI) |
| `paper/draft.md` | Zenodo DOI header; Data / Software Availability statements |
| `paper/BUILD.md` | Archival status complete |
| `paper/REPRODUCIBILITY_CHECKLIST.md` | DOI / release; archival checklist |
| `paper/IEEE_OUTLINE.md` | Zenodo DOI; Data Availability back matter |
| `paper/SUBMISSION_GUIDE.md` | Release / DOI / Data Availability checkboxes |
| `paper/CAMERA_READY_LAYOUT_REPORT.md` | Archival status complete |
| `paper/GITHUB_RELEASE_CHECKLIST.md` | Recreated; release complete |
| `paper/PUBLICATION_READINESS_REPORT.md` | Recreated; readiness 98/100 |
| `paper/FINAL_PUBLICATION_AUDIT.md` | Recreated; blockers resolved |
| `paper/main.pdf` | Recompiled after Data/Software Availability text update only |
| `FINAL_ZENODO_UPDATE_REPORT.md` | This report |

Not modified: `prototype/*.py`, `results/*.json` metrics, figure PNGs, table values, statistical analyses, conclusions.

---

## 2. DOI verification

| Check | Result |
|-------|--------|
| Canonical DOI | https://doi.org/10.5281/zenodo.21589032 |
| Present in README | Yes |
| Present in CITATION.cff | Yes (`doi: 10.5281/zenodo.21589032`) |
| Present in `.zenodo.json` | Yes |
| Present in `main.tex` / `draft.md` | Yes |
| Placeholder / TBD DOI strings | None found |

---

## 3. ORCID verification

| Check | Result |
|-------|--------|
| ORCID | 0009-0001-2613-2875 |
| README | Yes |
| CITATION.cff | Yes |
| `.zenodo.json` | Yes |
| Manuscript / draft | Yes (author block / header) |
| Fake ORCID `0000-0000` | None found |

---

## 4. Citation verification

Official software citation:

Lord Kingsley Baffoe. (2026). AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark (Version v1.0.1) [Computer software]. Zenodo. https://doi.org/10.5281/zenodo.21589032

| Location | Status |
|----------|--------|
| README Software Citation | Matches |
| README BibTeX `@software` | Matches DOI / Zenodo / v1.0.1 |
| CITATION.cff preferred-citation | type software; publisher Zenodo; doi set |

---

## 5. Data Availability verification

Manuscript and draft now state:

The source code, trained models, reproducibility artifacts, figures, supplementary materials, and software are permanently archived on Zenodo at https://doi.org/10.5281/zenodo.21589032. The development repository remains available on GitHub.

Software Availability statement added in `main.tex` and `draft.md` pointing to the same DOI (Version v1.0.1).

---

## 6. GitHub Release verification

| Item | Value |
|------|-------|
| Tag / version | v1.0.1 |
| Release title | v1.0.1 – Zenodo Metadata Update |
| Checklist | `paper/GITHUB_RELEASE_CHECKLIST.md` marked complete |
| README release badge | Points to `/releases/tag/v1.0.1` |

---

## 7. Zenodo verification

| Item | Value |
|------|-------|
| Title | AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark |
| Creator | Lord Kingsley Baffoe |
| ORCID | 0009-0001-2613-2875 |
| DOI | 10.5281/zenodo.21589032 |
| Version | v1.0.1 |
| publication_date | 2026-07-25 |
| Keywords | Cybersecurity, DevSecOps, Machine Learning, Threat Detection, Explainable AI, Cloud Security, CICIDS2017, XGBoost, SHAP, Cross-Domain Evaluation, Intrusion Detection |

---

## 8. Remaining publication blockers

None for archival metadata.

Optional venue process only:

- Switch `IEEEtran` `[conference]` to the target journal class at upload if required
- Confirm DOI field in the journal submission portal

---

## 9. Overall publication readiness score

98 / 100

Deduction reserved for optional venue-template switch at final upload (process, not science).

---

## 10. Scientific results confirmation

Confirmed: No experiments, datasets, models, evaluation metrics, figures, tables, statistical analyses, or scientific conclusions were modified. This update only synchronizes repository metadata, citations, software archival information, and publication documentation with the official Zenodo release.

Headline metrics remain:

- Simulated XGBoost F1 = 0.987  
- CICIDS native binary F1 = 0.821  
- Multiclass macro-F1 = 0.620  
- Transfer F1 = 0.182  
- McNemar p < 0.001  
- SHAP \|secrets_exposure_score\| = 4.17  
