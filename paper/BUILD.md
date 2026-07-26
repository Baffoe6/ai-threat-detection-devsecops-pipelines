# Building the IEEE LaTeX Paper

Title: AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark

## Prerequisites

Install a LaTeX distribution:
- Windows: [MiKTeX](https://miktex.org/) or TeX Live
- macOS: MacTeX
- Linux: `texlive-full`

## Compile from the `paper/` directory

```bash
cd paper
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

Output: `paper/main.pdf`

## One-line compile (Linux/macOS)

```bash
cd paper && pdflatex main.tex && bibtex main && pdflatex main.tex && pdflatex main.tex
```

## Windows PowerShell

```powershell
Set-Location paper
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

## Requirements

- `main.tex` — full IEEE conference paper
- `references.bib` — BibTeX bibliography (22 entries)
- `figures/` PNG plots — thirteen figures (generate via `python prototype/train_evaluate.py`)

## Before submission

1. Acknowledgment finalized for independently authored research
2. Install real CICIDS2017 data and re-run experiments (see `CICIDS2017_MANUAL_INSTALL.md`)
3. Verify figure resolution (300 DPI PNGs included)
4. Check page limit for target venue (typically 6--8 pages IEEE conference)

## Archival status

- [x] GitHub Release published: v1.0.1 – Zenodo Metadata Update
- [x] Zenodo DOI assigned: https://doi.org/10.5281/zenodo.21589032
- [x] Software archived on Zenodo
- [x] Camera-ready repository (layout + metadata synchronized)

Cite the software via DOI: https://doi.org/10.5281/zenodo.21589032

## Troubleshooting

| Issue | Fix |
|-------|-----|
| `File not found: figures/...` | Run experiment pipeline first or compile from `paper/` directory |
| Missing citations `?` | Run `bibtex main` between pdflatex passes |
| `IEEEtran.cls` not found | Install full TeX distribution |
