"""
Cross-validation, ablation studies, and publication-grade evaluation.

Paper relevance: Section IV (Experimental Setup), Section V (Results),
Section V-E (Ablation Study), Section V-F (Cross-Validation).
"""

import json
import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from baselines import RuleBasedBaseline
from config import (
    CV_FOLDS,
    FEATURE_COLUMNS,
    ISOLATION_FOREST_PARAMS,
    LABEL_COLUMN,
    RANDOM_FOREST_PARAMS,
    RANDOM_SEED,
    RESULTS_DIR,
    XGBOOST_PARAMS,
)
from data_generator import generate_dataset

logger = logging.getLogger(__name__)

ABLATION_CONFIGS = [
    {
        "name": "clean_separation",
        "benign_outlier_ratio": 0.0,
        "stealthy_threat_ratio": 0.0,
        "feature_noise_std": 0.0,
    },
    {
        "name": "partial_overlap",
        "benign_outlier_ratio": 0.10,
        "stealthy_threat_ratio": 0.15,
        "feature_noise_std": 0.04,
    },
    {
        "name": "full_overlap",
        "benign_outlier_ratio": 0.18,
        "stealthy_threat_ratio": 0.30,
        "feature_noise_std": 0.08,
    },
]


@dataclass
class FoldMetrics:
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    mcc: float
    roc_auc: float


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray | None = None) -> FoldMetrics:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    roc = 0.0
    if y_score is not None and len(np.unique(y_true)) > 1:
        roc = float(roc_auc_score(y_true, y_score))
    return FoldMetrics(
        accuracy=float(accuracy_score(y_true, y_pred)),
        precision=float(precision_score(y_true, y_pred, zero_division=0)),
        recall=float(recall_score(y_true, y_pred, zero_division=0)),
        f1_score=float(f1_score(y_true, y_pred, zero_division=0)),
        false_positive_rate=float(fpr),
        mcc=float(matthews_corrcoef(y_true, y_pred)),
        roc_auc=roc,
    )


def _aggregate_fold_metrics(folds: list[FoldMetrics]) -> dict[str, Any]:
    keys = ["accuracy", "precision", "recall", "f1_score", "false_positive_rate", "mcc", "roc_auc"]
    summary: dict[str, Any] = {}
    for key in keys:
        values = [getattr(f, key) for f in folds]
        summary[key] = round(float(np.mean(values)), 4)
        summary[f"{key}_std"] = round(float(np.std(values)), 4)
    return summary


def cross_validate_model(
    df: pd.DataFrame,
    model_name: str,
    n_splits: int = CV_FOLDS,
) -> dict[str, Any]:
    """Stratified k-fold cross-validation for one model."""
    X = df[FEATURE_COLUMNS].values
    y = df[LABEL_COLUMN].values
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_SEED)
    fold_results: list[FoldMetrics] = []

    for train_idx, test_idx in skf.split(X, y):
        X_train, X_test = X[train_idx], X[test_idx]
        y_train, y_test = y[train_idx], y[test_idx]
        scaler = StandardScaler()
        X_train_s = scaler.fit_transform(X_train)
        X_test_s = scaler.transform(X_test)

        if model_name == "isolation_forest":
            model = IsolationForest(**ISOLATION_FOREST_PARAMS)
            model.fit(X_train_s)
            y_pred = (model.predict(X_test_s) == -1).astype(int)
            y_score = -model.score_samples(X_test_s)
        elif model_name == "random_forest":
            model = RandomForestClassifier(**RANDOM_FOREST_PARAMS)
            model.fit(X_train_s, y_train)
            y_pred = model.predict(X_test_s)
            y_score = model.predict_proba(X_test_s)[:, 1]
        elif model_name == "xgboost":
            model = XGBClassifier(**XGBOOST_PARAMS)
            model.fit(X_train_s, y_train)
            y_pred = model.predict(X_test_s)
            y_score = model.predict_proba(X_test_s)[:, 1]
        else:
            raise ValueError(f"Unknown model: {model_name}")

        fold_results.append(_compute_metrics(y_test, y_pred, y_score))

    return {"model_name": model_name, **_aggregate_fold_metrics(fold_results), "folds": n_splits}


def run_cross_validation(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Run CV for all ML models."""
    models = ("isolation_forest", "random_forest", "xgboost")
    return [cross_validate_model(df, name) for name in models]


def run_ablation_study(seed: int = RANDOM_SEED) -> list[dict[str, Any]]:
    """
    Evaluate XGBoost under increasing overlap complexity.

    Demonstrates that ML advantage over rules widens as overlap increases.
    """
    baseline = RuleBasedBaseline()
    results: list[dict[str, Any]] = []

    for cfg in ABLATION_CONFIGS:
        df = generate_dataset(
            seed=seed,
            benign_outlier_ratio=cfg["benign_outlier_ratio"],
            stealthy_threat_ratio=cfg["stealthy_threat_ratio"],
            feature_noise_std=cfg["feature_noise_std"],
        )
        cv = cross_validate_model(df, "xgboost")
        rule = baseline.evaluate(df)
        results.append(
            {
                "config_name": cfg["name"],
                "benign_outlier_ratio": cfg["benign_outlier_ratio"],
                "stealthy_threat_ratio": cfg["stealthy_threat_ratio"],
                "feature_noise_std": cfg["feature_noise_std"],
                "xgboost_f1_mean": cv["f1_score"],
                "xgboost_f1_std": cv["f1_score_std"],
                "xgboost_fpr_mean": cv["false_positive_rate"],
                "rule_f1": rule["f1_score"],
                "rule_fpr": rule["false_positive_rate"],
                "rule_recall": rule["recall"],
                "xgboost_recall_mean": cv["recall"],
            }
        )
        logger.info(
            "Ablation [%s]: XGBoost F1=%.3f±%.3f, Rule F1=%.3f",
            cfg["name"],
            cv["f1_score"],
            cv["f1_score_std"],
            rule["f1_score"],
        )

    return results


def save_publication_results(
    holdout: list[dict],
    cv_results: list[dict],
    ablation: list[dict],
    baseline: dict,
    inference_ms: float,
    external_validation: dict | None = None,
    shap_analysis: dict | None = None,
    model_path: Path | None = None,
    run_verify: bool = True,
    extra: dict | None = None,
) -> Path:
    """Consolidate all publication metrics into one JSON artifact.

    When ``run_verify`` is False the artifact-verification block is not embedded
    (used when figures are generated after metrics; call ``embed_verification``
    afterwards so the figure freshness check reflects the final run).
    """
    from config import MODELS_DIR, PROJECT_ROOT, RANDOM_SEED

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    model_file = model_path or (MODELS_DIR / "threat_detector.joblib")

    payload = {
        "experiment_metadata": {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "author": "Lord Kingsley Baffoe",
            "affiliation": "St Mary's University, Twickenham, London, UK",
            "repository": "https://github.com/Baffoe6/ai-threat-detection-devsecops-pipelines",
            "random_seed": RANDOM_SEED,
            "pipeline_command": "python prototype/train_evaluate.py",
            "model_artifact": str(model_file.relative_to(PROJECT_ROOT)),
            "model_saved_utc": (
                datetime.fromtimestamp(model_file.stat().st_mtime, tz=timezone.utc).isoformat()
                if model_file.exists()
                else None
            ),
            "results_generated_from_latest_model": True,
        },
        "holdout_test": holdout,
        "cross_validation": cv_results,
        "ablation_study": ablation,
        "rule_based_baseline": baseline,
        "inference_latency_ms": round(inference_ms, 3),
    }
    if external_validation is not None:
        payload["external_validation_cicids2017"] = external_validation
    if shap_analysis is not None:
        payload["shap_explainability"] = shap_analysis
    if extra:
        payload.update(extra)
    path = RESULTS_DIR / "publication_metrics.json"
    path.write_text(json.dumps(payload, indent=2))
    logger.info("Publication metrics saved to %s", path)

    if run_verify:
        from verify_artifacts import verify_artifacts as _verify

        payload["artifact_verification"] = _verify()
        path.write_text(json.dumps(payload, indent=2))
    return path


def embed_verification() -> dict:
    """Run artifact verification and embed the report into publication_metrics.json."""
    from verify_artifacts import verify_artifacts as _verify

    path = RESULTS_DIR / "publication_metrics.json"
    report = _verify()
    if path.exists():
        payload = json.loads(path.read_text())
        payload["artifact_verification"] = report
        path.write_text(json.dumps(payload, indent=2))
    return report
