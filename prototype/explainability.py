"""
SHAP explainability for XGBoost threat detection model.

Generates summary and bar plots for SOC interpretability (Section V-H).
"""

import json
import logging
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from config import FEATURE_COLUMNS, FIGURES_DIR, RESULTS_DIR

logger = logging.getLogger(__name__)
FIG_DPI = 300


def _humanize(feature: str) -> str:
    return feature.replace("_", " ").title()


def generate_shap_analysis(detector, df, max_background: int = 200, max_explain: int = 400) -> dict:
    """
    Compute SHAP values for XGBoost and save publication figures.

    Returns top feature rankings for inclusion in publication_metrics.json.
    """
    try:
        import shap
    except ImportError as exc:
        raise ImportError("Install shap: pip install shap") from exc

    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    model = detector.models["xgboost"]
    X = detector.scaler.transform(df[FEATURE_COLUMNS].values)

    rng = np.random.default_rng(42)
    bg_idx = rng.choice(len(X), size=min(max_background, len(X)), replace=False)
    ex_idx = rng.choice(len(X), size=min(max_explain, len(X)), replace=False)
    background = X[bg_idx]
    explain = X[ex_idx]

    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(explain)

    # --- Summary beeswarm (custom for IEEE readability) ---
    plt.figure(figsize=(10, 6))
    shap.summary_plot(
        shap_values,
        explain,
        feature_names=[_humanize(f) for f in FEATURE_COLUMNS],
        show=False,
        plot_size=None,
    )
    summary_path = FIGURES_DIR / "shap_summary.png"
    plt.tight_layout()
    plt.savefig(summary_path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close()
    logger.info("Saved %s", summary_path)

    # --- Mean |SHAP| bar chart ---
    mean_abs = np.abs(shap_values).mean(axis=0)
    order = np.argsort(mean_abs)[::-1]
    sorted_features = [_humanize(FEATURE_COLUMNS[i]) for i in order]
    sorted_values = mean_abs[order]

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.barh(sorted_features[::-1], sorted_values[::-1], color=plt.cm.Blues(np.linspace(0.4, 0.9, len(order))))
    ax.set_xlabel("Mean |SHAP value|")
    ax.set_title("SHAP Feature Importance — XGBoost Threat Detector")
    fig.tight_layout()
    bar_path = FIGURES_DIR / "shap_bar.png"
    fig.savefig(bar_path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", bar_path)

    top_features = [
        {"feature": FEATURE_COLUMNS[i], "mean_abs_shap": round(float(mean_abs[i]), 5)}
        for i in order[:5]
    ]

    payload = {
        "method": "TreeExplainer (SHAP)",
        "model": "xgboost",
        "samples_explained": len(explain),
        "top_features": top_features,
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    shap_path = RESULTS_DIR / "shap_analysis.json"
    shap_path.write_text(json.dumps(payload, indent=2))
    logger.info("SHAP analysis saved to %s", shap_path)

    return payload
