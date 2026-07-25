"""
Verify that metrics, figures, and model artifacts belong to the same experiment run.

Paper relevance: Artifact Evaluation / Reproducibility Checklist.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from config import FIGURES_DIR, MODELS_DIR, PROJECT_ROOT, RESULTS_DIR

REQUIRED_FIGURES = [
    "confusion_matrices.png",
    "roc_curves.png",
    "feature_importance.png",
    "model_comparison.png",
    "feature_distributions.png",
    "cv_results.png",
    "ablation_study.png",
    "mcc_comparison.png",
    "cicids2017_validation.png",
    "shap_summary.png",
    "shap_bar.png",
]

REQUIRED_RESULTS = [
    RESULTS_DIR / "evaluation_metrics.json",
    RESULTS_DIR / "publication_metrics.json",
    RESULTS_DIR / "shap_analysis.json",
]

MODEL_PATH = MODELS_DIR / "threat_detector.joblib"


def verify_artifacts() -> dict:
    """Check artifact presence and temporal consistency with the saved model."""
    issues: list[str] = []
    model_mtime = MODEL_PATH.stat().st_mtime if MODEL_PATH.exists() else None

    if not MODEL_PATH.exists():
        issues.append("Missing trained model: prototype/models/threat_detector.joblib")

    for path in REQUIRED_RESULTS:
        if not path.exists():
            issues.append(f"Missing results file: {path.relative_to(PROJECT_ROOT)}")
        elif model_mtime and path.stat().st_mtime < model_mtime - 2:
            issues.append(
                f"Stale results (older than model): {path.relative_to(PROJECT_ROOT)}"
            )

    missing_figures = [
        f for f in REQUIRED_FIGURES if not (FIGURES_DIR / f).exists()
    ]
    if missing_figures:
        issues.append(f"Missing figures: {', '.join(missing_figures)}")
    elif model_mtime:
        stale_figs = [
            f
            for f in REQUIRED_FIGURES
            if (FIGURES_DIR / f).stat().st_mtime < model_mtime - 2
        ]
        if stale_figs:
            issues.append(f"Stale figures (older than model): {', '.join(stale_figs)}")

    report = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "model_artifact": str(MODEL_PATH.relative_to(PROJECT_ROOT)),
        "model_timestamp_utc": (
            datetime.fromtimestamp(model_mtime, tz=timezone.utc).isoformat()
            if model_mtime
            else None
        ),
        "figures_count": len(REQUIRED_FIGURES) - len(missing_figures),
        "figures_expected": len(REQUIRED_FIGURES),
        "status": "PASS" if not issues else "FAIL",
        "issues": issues,
    }
    out = RESULTS_DIR / "artifact_verification.json"
    out.write_text(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    result = verify_artifacts()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["status"] == "PASS" else 1)
