# Camera-Ready Layout Report

Manuscript: AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark  
Date: 2026-07-25  
Artifact: `paper/main.pdf` (9 pages)  
Scope: IEEE formatting and presentation only — scientific content unchanged

---

## 1. Layout Issues Fixed

| Issue | Resolution |
|-------|------------|
| Table IX / Table X overlap | Separated float queues: Table IX remains `table[!t]`; Table X demoted to single-column `table[!t]`; `\FloatBarrier` inserted after binary-validation figure (before multiclass) and before Discussion |
| Float congestion in Results | Tuned float fractions / counters; visual-analysis figures use `[ht]`; tightened `\textfloatsep` / `\dbltextfloatsep` |
| Last-page reference imbalance | `\IEEEtriggeratref{17}` for bibliography column break (IEEEtran native) |
| Feature-name column overflow | Feature / mapping tables use `table` or `\footnotesize` within IEEE norms |

Verified (text extraction + page renders):

- Table IX and Table X appear fully on page 6, both completely readable  
- Values intact (e.g., XGBoost F1 `0.821`, multiclass macro-F1 `0.620`)  
- No Discussion / Limitations text interleaved with either table  
- Discussion begins cleanly on page 8  

---

## 2. Bibliography Corrections

| Key | Correction |
|-----|------------|
| `mitre2024attack` | `@misc` with author, title, year, url |
| `gama2014survey` | `@article` (ACM Computing Surveys, vol. 46, no. 4, pp. 1–37, 2014, DOI) |
| `ring2019survey` | `@article` (Computers & Security) with volume/pages/DOI |

BibTeX completes with no empty-field warnings. No fabricated metadata beyond published DOIs for known journal articles.

---

## 3. Table V (CICIDS Mapping)

Option A applied: Table V expanded to all ten pipeline features from `prototype/cicids_adapter.py` / `CICIDS2017_FEATURE_MAPPING.md`:

1. `build_duration_sec` ← Flow Duration  
2. `failed_steps` ← RST Flag Count  
3. `commit_frequency_24h` ← Flow Packets/s  
4. `privilege_escalation_attempts` ← SYN Flag Count  
5. `container_scan_critical` ← CWE + ECE Flag Count  
6. `network_egress_mb` ← Total Length of Fwd Packets / Flow Bytes/s  
7. `api_calls_per_min` ← (Fwd + Bwd Packets/s) × 60  
8. `rbac_violations` ← URG Flag Count, Down/Up Ratio  
9. `secrets_exposure_score` ← Destination Port (port-risk)  
10. `off_hours_activity` ← Idle Mean  

Label handling documented in the caption (not as a false feature row).

---

## 4. Float Verification

| Check | Status |
|-------|--------|
| No table–text pixel overlap | Pass |
| No cropped figures | Pass |
| No clipped / duplicated captions | Pass |
| Missing figure/table references | None |
| Undefined citations | None |
| Cross-refs (`\ref` / `\cite`) | Resolve |

---

## 5. Remaining LaTeX Warnings

| Type | Notes |
|------|--------|
| Overfull `\hbox` | None in final build |
| Underfull `\hbox` (badness 10000) | A few — long protocol paragraphs / narrow columns; accepted |
| Overfull `\vbox` (~0.9 pt) | Cosmetic page-break residual; accepted |
| Undefined refs/citations | None |

---

## 6. Scientific Content Confirmation

Not modified:

- Metrics, experiments, models, datasets, JSON outputs  
- SHAP values and figure PNG assets  
- Table numeric values  
- Title, author, ORCID, affiliation, acknowledgment  
- Conclusions and scientific claims  

Modified only: float placement, table environments (`table` vs `table`), Table V completeness from existing code mappings, bibliography entry types/fields, IEEE layout parameters.

---

## 7. Final Publication Status

| Item | Result |
|------|--------|
| Compile sequence `pdflatex` → `bibtex` → `pdflatex` → `pdflatex` | Success |
| `paper/main.pdf` | Generated (9 pages) |
| Table IX / Table X overlap | Resolved |
| Table V complete (10 features) | Yes |
| Bibliography complete | Yes |
| Camera-ready for journal submission (layout) | Yes |

Note: Document class remains `IEEEtran` `[conference]` as previously configured. Switch to the target journal class at upload if required; float/bibliography fixes are portable.

---

## Archival status (complete)

- [x] GitHub Release published (v1.0.1)
- [x] Zenodo DOI assigned: https://doi.org/10.5281/zenodo.21589032
- [x] Software archived
- [x] Camera-ready repository

See `paper/GITHUB_RELEASE_CHECKLIST.md` and `FINAL_ZENODO_UPDATE_REPORT.md`.

---

Layout-only camera-ready pass. Scientific results were not regenerated.
