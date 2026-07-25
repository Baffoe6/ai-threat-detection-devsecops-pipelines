"""
Multi-model threat detection engine for DevSecOps pipeline telemetry.

Supports:
  - Isolation Forest (unsupervised anomaly detection)
  - Random Forest (supervised classification)
  - XGBoost (supervised gradient boosting)

Paper relevance: Section III (Methodology) — Detection Models.
"""

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from config import (
    CV_FOLDS,
    FEATURE_COLUMNS,
    ISOLATION_FOREST_PARAMS,
    LABEL_COLUMN,
    MODELS_DIR,
    RANDOM_FOREST_PARAMS,
    RANDOM_SEED,
    RESULTS_DIR,
    TEST_SIZE,
    XGBOOST_PARAMS,
)

logger = logging.getLogger(__name__)


@dataclass
class ModelResult:
    """Container for evaluation metrics (used in Results section)."""

    model_name: str
    accuracy: float
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    mcc: float = 0.0
    roc_auc: float = 0.0
    confusion: list[list[int]] = field(default_factory=list)
    classification_report: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "accuracy": round(self.accuracy, 4),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "mcc": round(self.mcc, 4),
            "roc_auc": round(self.roc_auc, 4),
            "confusion_matrix": self.confusion,
        }


class ThreatDetector:
    """
    Unified interface for training, evaluating, and persisting
    threat detection models on DevSecOps telemetry features.
    """

    MODEL_NAMES = ("isolation_forest", "random_forest", "xgboost")

    def __init__(self) -> None:
        self.scaler = StandardScaler()
        self.models: dict[str, Any] = {}
        self._fitted = False

    def _prepare_features(self, df: pd.DataFrame) -> np.ndarray:
        return df[FEATURE_COLUMNS].values

    def _split_data(
        self, df: pd.DataFrame
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        X = self._prepare_features(df)
        y = df[LABEL_COLUMN].values
        return train_test_split(
            X, y, test_size=TEST_SIZE, random_state=RANDOM_SEED, stratify=y
        )

    def train(self, df: pd.DataFrame) -> None:
        """Train all three detection models on labeled telemetry."""
        X_train, X_test, y_train, y_test = self._split_data(df)

        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        # --- Isolation Forest (unsupervised; labels used only for eval) ---
        iso = IsolationForest(**ISOLATION_FOREST_PARAMS)
        iso.fit(X_train_scaled)
        self.models["isolation_forest"] = iso

        # --- Random Forest (supervised) ---
        rf = RandomForestClassifier(**RANDOM_FOREST_PARAMS)
        rf.fit(X_train_scaled, y_train)
        self.models["random_forest"] = rf

        # --- XGBoost (supervised) ---
        xgb = XGBClassifier(**XGBOOST_PARAMS)
        xgb.fit(X_train_scaled, y_train)
        self.models["xgboost"] = xgb

        self._X_test = X_test_scaled
        self._y_test = y_test
        self._fitted = True
        logger.info("All models trained on %d samples", len(X_train))

    def _predict(self, model_name: str, X: np.ndarray) -> np.ndarray:
        model = self.models[model_name]
        if model_name == "isolation_forest":
            # Isolation Forest: -1 = anomaly, 1 = normal
            raw = model.predict(X)
            return (raw == -1).astype(int)
        return model.predict(X)

    def evaluate(self, model_name: str) -> ModelResult:
        """Compute classification metrics for a trained model."""
        if not self._fitted:
            raise RuntimeError("Train models before evaluation.")

        y_pred = self._predict(model_name, self._X_test)
        y_true = self._y_test
        y_score = self.get_threat_scores(model_name)

        tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        roc = float(roc_auc_score(y_true, y_score)) if len(np.unique(y_true)) > 1 else 0.0

        report = classification_report(y_true, y_pred, digits=4)

        return ModelResult(
            model_name=model_name,
            accuracy=accuracy_score(y_true, y_pred),
            precision=precision_score(y_true, y_pred, zero_division=0),
            recall=recall_score(y_true, y_pred, zero_division=0),
            f1=f1_score(y_true, y_pred, zero_division=0),
            false_positive_rate=fpr,
            mcc=matthews_corrcoef(y_true, y_pred),
            roc_auc=roc,
            confusion=confusion_matrix(y_true, y_pred).tolist(),
            classification_report=report,
        )

    def evaluate_all(self) -> list[ModelResult]:
        return [self.evaluate(name) for name in self.MODEL_NAMES]

    def get_test_labels(self) -> np.ndarray:
        """Return ground-truth labels for the held-out test split."""
        if not self._fitted:
            raise RuntimeError("Train models before accessing test labels.")
        return self._y_test

    def get_test_predictions(self, model_name: str) -> np.ndarray:
        """Return binary predictions on the test split."""
        if not self._fitted:
            raise RuntimeError("Train models before accessing predictions.")
        return self._predict(model_name, self._X_test)

    def get_threat_scores(self, model_name: str) -> np.ndarray:
        """
        Return continuous threat scores for ROC analysis (higher = more anomalous).

        Isolation Forest uses inverted score samples; supervised models use P(threat).
        """
        if not self._fitted:
            raise RuntimeError("Train models before accessing scores.")

        model = self.models[model_name]
        if model_name == "isolation_forest":
            return -model.score_samples(self._X_test)
        return model.predict_proba(self._X_test)[:, 1]

    def get_feature_importance(self, model_name: str) -> dict[str, float]:
        """Extract feature importance from tree-based supervised models."""
        if model_name not in ("random_forest", "xgboost"):
            raise ValueError("Feature importance available for random_forest and xgboost only.")
        model = self.models[model_name]
        values = model.feature_importances_
        return dict(sorted(zip(FEATURE_COLUMNS, values), key=lambda x: x[1], reverse=True))

    def predict_single(self, features: dict[str, float], model_name: str = "xgboost") -> dict:
        """
        Score a single pipeline event (used by Flask API).

        Returns prediction, probability (if available), and risk level.
        """
        if not self._fitted:
            raise RuntimeError("Train or load models before prediction.")

        row = np.array([[features[col] for col in FEATURE_COLUMNS]])
        scaled = self.scaler.transform(row)

        model = self.models[model_name]
        if model_name == "isolation_forest":
            pred = int(model.predict(scaled)[0] == -1)
            score = float(-model.score_samples(scaled)[0])
        else:
            pred = int(model.predict(scaled)[0])
            proba = model.predict_proba(scaled)[0]
            score = float(proba[1])

        risk = "HIGH" if pred == 1 else "LOW"
        if pred == 0 and score > 0.3:
            risk = "MEDIUM"

        return {
            "is_threat": bool(pred),
            "risk_level": risk,
            "confidence_score": round(score, 4),
            "model_used": model_name,
        }

    def save(self, prefix: str = "threat_detector") -> Path:
        """Persist scaler and models for deployment."""
        MODELS_DIR.mkdir(parents=True, exist_ok=True)
        artifact = MODELS_DIR / f"{prefix}.joblib"
        joblib.dump({"scaler": self.scaler, "models": self.models}, artifact)
        logger.info("Models saved to %s", artifact)
        return artifact

    def load(self, prefix: str = "threat_detector") -> None:
        artifact = MODELS_DIR / f"{prefix}.joblib"
        if not artifact.exists():
            raise FileNotFoundError(f"No saved model at {artifact}")
        data = joblib.load(artifact)
        self.scaler = data["scaler"]
        self.models = data["models"]
        self._fitted = True
        logger.info("Models loaded from %s", artifact)


def save_results(results: list[ModelResult], filename: str = "evaluation_metrics.json") -> Path:
    """Write evaluation metrics to results/ for paper tables."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    path = RESULTS_DIR / filename
    payload = [r.to_dict() for r in results]
    path.write_text(json.dumps(payload, indent=2))
    logger.info("Results saved to %s", path)
    return path
