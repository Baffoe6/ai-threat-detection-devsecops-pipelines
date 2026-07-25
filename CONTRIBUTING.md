# Contributing

Thank you for your interest in contributing to AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines: Cross-Domain Evaluation Using the Complete CICIDS2017 Benchmark. This project supports academic research and open-source DevSecOps tooling.

## How to Contribute

### 1. Report Issues

Open a GitHub issue for:

- Bugs in the prototype or experiment pipeline
- Documentation gaps
- Suggestions for datasets, models, or paper improvements

Include steps to reproduce, Python version, and relevant log output.

### 2. Propose Changes

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-change`
3. Make focused changes with clear commit messages
4. Run the experiment pipeline locally before submitting
5. Open a pull request with a concise summary and test plan

### 3. Development Setup

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cd prototype
python train_evaluate.py
python visualize_results.py
```

### 4. Coding Standards

- Follow existing module structure under `prototype/`
- Keep experiment parameters in `prototype/config.py` for reproducibility
- Add docstrings explaining paper relevance (Methodology / Results sections)
- Avoid committing datasets, models, or secrets (see `.gitignore`)
- Prefer minimal, focused diffs over large refactors

### 5. Research Contributions

We welcome contributions that improve academic rigor:

- Additional MITRE ATT&CK scenario mappings
- External dataset adapters (CICIDS2017, K8s audit logs)
- Evaluation metrics and visualizations
- Paper draft improvements (with citations in `paper/references.bib`)

### 6. Pull Request Checklist

- [ ] `python prototype/train_evaluate.py` completes without errors
- [ ] `results/evaluation_metrics.json` updated if experiment logic changed
- [ ] Paper figures regenerated if ML or data generation changed
- [ ] README updated if setup or usage changed
- [ ] No secrets, credentials, or large binary artifacts committed

## Code of Conduct

Be respectful and constructive. This project aims to support cybersecurity research and education for all contributors.

## Questions

For research collaboration or supervision-related questions, contact the project maintainer listed in `README.md`.
