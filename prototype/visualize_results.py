"""
Generate publication figures for the research paper.

Produces confusion matrices, ROC curves, feature importance plots, and
model comparison charts saved to paper/figures/.

Usage:
    python visualize_results.py

Paper relevance: Section V (Results) — Figures.
"""

import json
import logging
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    auc,
    confusion_matrix,
    matthews_corrcoef,
    roc_curve,
)

sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import FEATURE_COLUMNS, FIGURES_DIR, RESULTS_DIR
from data_generator import load_dataset
from detector import ThreatDetector

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
logger = logging.getLogger(__name__)

# IEEE-friendly styling
plt.style.use("seaborn-v0_8-whitegrid")
sns.set_palette("colorblind")
FIG_DPI = 300
MODEL_LABELS = {
    "isolation_forest": "Isolation Forest",
    "random_forest": "Random Forest",
    "xgboost": "XGBoost",
}


def _ensure_output_dir() -> Path:
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    return FIGURES_DIR


def plot_confusion_matrices(detector: ThreatDetector, output_dir: Path) -> Path:
    """Confusion matrix heatmap for each model."""
    y_true = detector.get_test_labels()
    fig, axes = plt.subplots(1, 3, figsize=(14, 4))

    for ax, model_name in zip(axes, ThreatDetector.MODEL_NAMES):
        y_pred = detector.get_test_predictions(model_name)
        cm = confusion_matrix(y_true, y_pred)
        sns.heatmap(
            cm,
            annot=True,
            fmt="d",
            cmap="Blues",
            ax=ax,
            cbar=False,
            xticklabels=["Benign", "Threat"],
            yticklabels=["Benign", "Threat"],
        )
        ax.set_title(MODEL_LABELS[model_name])
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")

    fig.suptitle("Confusion Matrices — DevSecOps Threat Detection", fontsize=13, y=1.02)
    fig.tight_layout()
    path = output_dir / "confusion_matrices.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_roc_curves(detector: ThreatDetector, output_dir: Path) -> Path:
    """ROC curves for all three models."""
    y_true = detector.get_test_labels()
    fig, ax = plt.subplots(figsize=(7, 6))

    for model_name in ThreatDetector.MODEL_NAMES:
        scores = detector.get_threat_scores(model_name)
        fpr, tpr, _ = roc_curve(y_true, scores)
        roc_auc = auc(fpr, tpr)
        ax.plot(fpr, tpr, lw=2, label=f"{MODEL_LABELS[model_name]} (AUC = {roc_auc:.3f})")

    ax.plot([0, 1], [0, 1], "k--", lw=1, label="Random baseline")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.05)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curves — Threat Detection Models")
    ax.legend(loc="lower right")
    fig.tight_layout()
    path = output_dir / "roc_curves.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_feature_importance(detector: ThreatDetector, output_dir: Path) -> Path:
    """Side-by-side feature importance for Random Forest and XGBoost."""
    fig, axes = plt.subplots(1, 2, figsize=(13, 5))

    for ax, model_name in zip(axes, ("random_forest", "xgboost")):
        importance = detector.get_feature_importance(model_name)
        features = list(importance.keys())
        values = list(importance.values())
        colors = sns.color_palette("colorblind", len(features))
        ax.barh(features[::-1], values[::-1], color=colors[::-1])
        ax.set_title(f"Feature Importance — {MODEL_LABELS[model_name]}")
        ax.set_xlabel("Importance")

    fig.suptitle("Top Predictive Features for Pipeline Threat Detection", fontsize=13, y=1.02)
    fig.tight_layout()
    path = output_dir / "feature_importance.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_model_comparison(output_dir: Path) -> Path:
    """Bar chart comparing F1, Precision, Recall, and FPR across models."""
    metrics_path = RESULTS_DIR / "evaluation_metrics.json"
    if not metrics_path.exists():
        raise FileNotFoundError("Run train_evaluate.py before generating comparison chart.")

    results = json.loads(metrics_path.read_text())
    models = [MODEL_LABELS[r["model_name"]] for r in results]
    metrics = ["precision", "recall", "f1_score"]
    x = np.arange(len(models))
    width = 0.22

    fig, ax = plt.subplots(figsize=(10, 5))
    for i, metric in enumerate(metrics):
        values = [r[metric] for r in results]
        ax.bar(x + i * width, values, width, label=metric.replace("_", " ").title())

    ax.set_xticks(x + width)
    ax.set_xticklabels(models)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Score")
    ax.set_title("Model Performance Comparison")
    ax.legend(loc="lower right")

    # Annotate FPR as text below chart
    fpr_text = " | ".join(
        f"{MODEL_LABELS[r['model_name']]} FPR={r['false_positive_rate']:.3f}" for r in results
    )
    fig.text(0.5, -0.02, fpr_text, ha="center", fontsize=9)

    fig.tight_layout()
    path = output_dir / "model_comparison.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_feature_distributions(df, output_dir: Path) -> Path:
    """Distribution of top features by class (EDA-style figure for paper)."""
    key_features = [
        "secrets_exposure_score",
        "network_egress_mb",
        "rbac_violations",
        "api_calls_per_min",
    ]
    fig, axes = plt.subplots(2, 2, figsize=(11, 8))
    axes = axes.ravel()

    for ax, feature in zip(axes, key_features):
        benign = df[df["is_threat"] == 0][feature]
        threat = df[df["is_threat"] == 1][feature]
        ax.hist(benign, bins=30, alpha=0.6, label="Benign", density=True)
        ax.hist(threat, bins=30, alpha=0.6, label="Threat", density=True)
        ax.set_title(feature.replace("_", " ").title())
        ax.legend()

    fig.suptitle("Feature Distributions by Class (with Overlap)", fontsize=13)
    fig.tight_layout()
    path = output_dir / "feature_distributions.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_cv_results(output_dir: Path) -> Path | None:
    """Grouped bar chart of 5-fold CV F1 with error bars."""
    pub_path = RESULTS_DIR / "publication_metrics.json"
    if not pub_path.exists():
        logger.warning("No publication_metrics.json — skipping CV figure.")
        return None

    cv = json.loads(pub_path.read_text())["cross_validation"]
    labels = [MODEL_LABELS[r["model_name"]] for r in cv]
    f1 = [r["f1_score"] for r in cv]
    f1_std = [r["f1_score_std"] for r in cv]

    fig, ax = plt.subplots(figsize=(8, 5))
    x = np.arange(len(labels))
    ax.bar(x, f1, yerr=f1_std, capsize=5, color=sns.color_palette("colorblind", len(labels)))
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("F1-Score")
    ax.set_title("5-Fold Stratified Cross-Validation (mean ± std)")
    fig.tight_layout()
    path = output_dir / "cv_results.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_ablation_study(output_dir: Path) -> Path | None:
    """Ablation: XGBoost vs rule baseline across overlap configurations."""
    pub_path = RESULTS_DIR / "publication_metrics.json"
    if not pub_path.exists():
        logger.warning("No publication_metrics.json — skipping ablation figure.")
        return None

    ablation = json.loads(pub_path.read_text())["ablation_study"]
    configs = [a["config_name"].replace("_", " ").title() for a in ablation]
    xgb_f1 = [a["xgboost_f1_mean"] for a in ablation]
    rule_f1 = [a["rule_f1"] for a in ablation]
    x = np.arange(len(configs))
    width = 0.35

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(x - width / 2, rule_f1, width, label="Rule-Based Baseline")
    ax.bar(x + width / 2, xgb_f1, width, label="XGBoost (5-fold CV mean)")
    ax.set_xticks(x)
    ax.set_xticklabels(configs)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("F1-Score")
    ax.set_title("Ablation Study: Effect of Class Overlap on Detection Performance")
    ax.legend()
    fig.tight_layout()
    path = output_dir / "ablation_study.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_mcc_comparison(output_dir: Path) -> Path | None:
    """MCC comparison including rule baseline — better for imbalanced security data."""
    pub_path = RESULTS_DIR / "publication_metrics.json"
    if not pub_path.exists():
        return None

    data = json.loads(pub_path.read_text())
    holdout = data["holdout_test"]
    baseline = data["rule_based_baseline"]

    names = [MODEL_LABELS[r["model_name"]] for r in holdout] + ["Rule Baseline"]
    mcc = [r["mcc"] for r in holdout] + [baseline["mcc"]]

    fig, ax = plt.subplots(figsize=(9, 5))
    colors = list(sns.color_palette("colorblind", len(names)))
    colors[-1] = (0.6, 0.6, 0.6)
    ax.bar(names, mcc, color=colors)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Matthews Correlation Coefficient (MCC)")
    ax.set_title("MCC Comparison — Hold-Out Test Set")
    plt.xticks(rotation=15, ha="right")
    fig.tight_layout()
    path = output_dir / "mcc_comparison.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_cicids_external_validation(output_dir: Path) -> Path | None:
    """Bar chart: native vs transfer XGBoost F1 on CICIDS2017 mapped data."""
    pub_path = RESULTS_DIR / "publication_metrics.json"
    if not pub_path.exists():
        return None
    data = json.loads(pub_path.read_text())
    ext = data.get("external_validation_cicids2017")
    if not ext:
        return None

    native = ext["native_cicids2017"]["xgboost"]["f1_score"]
    transfer = ext["transfer_simulated_to_cicids"]["xgboost"]["f1_score"]
    rule = ext["native_cicids2017"]["rule_baseline"]["f1_score"]

    labels = ["Native CICIDS2017\n(train/test mapped)", "Transfer\n(sim train, CICIDS test)", "Rule Baseline\n(CICIDS2017)"]
    values = [native, transfer, rule]
    colors = sns.color_palette("colorblind", 3)

    mode = ext.get("evaluation_mode", "")
    source = ext.get("data_source", "")
    subtitle = ""
    if source == "full_machinelearningcsv":
        subtitle = f"\nFull eight-file dataset ({ext.get('mapped_rows', 0):,} flows)"

    fig, ax = plt.subplots(figsize=(8, 5))
    ax.bar(labels, values, color=colors)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("F1-Score")
    ax.set_title("External Validation — CICIDS2017 Mapped to Pipeline Features" + subtitle)
    for i, v in enumerate(values):
        ax.text(i, v + 0.02, f"{v:.3f}", ha="center", fontsize=10)
    fig.tight_layout()
    path = output_dir / "cicids2017_validation.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_cicids_multiclass(output_dir: Path) -> Path | None:
    """Per-class F1 bar chart for the multiclass CICIDS2017 attack-category model."""
    pub_path = RESULTS_DIR / "publication_metrics.json"
    if not pub_path.exists():
        return None
    ext = json.loads(pub_path.read_text()).get("external_validation_cicids2017") or {}
    mc = ext.get("native_multiclass_cicids2017")
    if not mc:
        return None

    per_class = mc["per_class"]
    cats = list(per_class.keys())
    f1s = [per_class[c]["f1_score"] for c in cats]
    order = np.argsort(f1s)[::-1]
    cats = [cats[i] for i in order]
    f1s = [f1s[i] for i in order]
    colors = sns.color_palette("colorblind", len(cats))

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.bar(cats, f1s, color=colors)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("F1-Score")
    ax.set_title(
        f"CICIDS2017 Multiclass Detection — Per-Class F1 "
        f"(macro={mc['macro_f1']:.3f}, weighted={mc['weighted_f1']:.3f})"
    )
    for i, v in enumerate(f1s):
        ax.text(i, v + 0.02, f"{v:.2f}", ha="center", fontsize=9)
    plt.xticks(rotation=25, ha="right")
    fig.tight_layout()
    path = output_dir / "cicids2017_multiclass.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def plot_cicids_multiclass_confusion(output_dir: Path) -> Path | None:
    """Row-normalised confusion matrix for the multiclass CICIDS2017 model."""
    pub_path = RESULTS_DIR / "publication_metrics.json"
    if not pub_path.exists():
        return None
    ext = json.loads(pub_path.read_text()).get("external_validation_cicids2017") or {}
    mc = ext.get("native_multiclass_cicids2017")
    if not mc:
        return None

    cm = np.array(mc["confusion_matrix"], dtype=float)
    labels = mc["class_labels"]
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(cm, row_sums, out=np.zeros_like(cm), where=row_sums > 0)

    fig, ax = plt.subplots(figsize=(9, 7))
    sns.heatmap(
        cm_norm,
        annot=True,
        fmt=".2f",
        cmap="Blues",
        xticklabels=labels,
        yticklabels=labels,
        cbar_kws={"label": "Row-normalised proportion"},
        ax=ax,
    )
    ax.set_xlabel("Predicted category")
    ax.set_ylabel("Actual category")
    ax.set_title("CICIDS2017 Multiclass Confusion Matrix (row-normalised)")
    plt.xticks(rotation=30, ha="right")
    plt.yticks(rotation=0)
    fig.tight_layout()
    path = output_dir / "cicids2017_multiclass_confusion.png"
    fig.savefig(path, dpi=FIG_DPI, bbox_inches="tight")
    plt.close(fig)
    logger.info("Saved %s", path)
    return path


def generate_all_figures(
    detector: ThreatDetector | None = None,
    df: pd.DataFrame | None = None,
) -> list[Path]:
    """
    Generate all paper figures.

    Pass a trained detector from train_evaluate.py to avoid retraining.
    """
    output_dir = _ensure_output_dir()
    if df is None:
        df = load_dataset()
    if detector is None:
        detector = ThreatDetector()
        logger.info("Training models for figure generation...")
        detector.train(df)
    elif not detector._fitted:
        detector.train(df)

    paths = [
        plot_confusion_matrices(detector, output_dir),
        plot_roc_curves(detector, output_dir),
        plot_feature_importance(detector, output_dir),
        plot_model_comparison(output_dir),
        plot_feature_distributions(df, output_dir),
    ]
    for plot_fn in (
        plot_cv_results,
        plot_ablation_study,
        plot_mcc_comparison,
        plot_cicids_external_validation,
        plot_cicids_multiclass,
        plot_cicids_multiclass_confusion,
    ):
        extra = plot_fn(output_dir)
        if extra:
            paths.append(extra)
    return paths


if __name__ == "__main__":
    saved = generate_all_figures()
    print(f"\nGenerated {len(saved)} figures in {FIGURES_DIR}:")
    for p in saved:
        print(f"  - {p.name}")
