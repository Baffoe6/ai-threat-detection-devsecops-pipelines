"""
Rule-based baseline detectors for comparative evaluation.

Static thresholds mimic conventional SOC playbooks and provide a
lower bound for ML model improvement claims (Section V-B).
"""

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
)

from config import FEATURE_COLUMNS, LABEL_COLUMN


class RuleBasedBaseline:
    """
    Multi-signal threshold detector aligned with common DevSecOps runbooks.

    Flags an event as threat if ANY high-confidence rule fires, OR if
    two or more medium-confidence signals co-occur.
    """

    HIGH_RULES = {
        "secrets_exposure_score": lambda v: v >= 0.45,
        "privilege_escalation_attempts": lambda v: v >= 2,
        "rbac_violations": lambda v: v >= 3,
    }

    MEDIUM_RULES = {
        "container_scan_critical": lambda v: v >= 2,
        "network_egress_mb": lambda v: v >= 350,
        "api_calls_per_min": lambda v: v >= 120,
        "off_hours_activity": lambda v: v >= 1,
        "failed_steps": lambda v: v >= 3,
    }

    name = "rule_based_baseline"

    def predict(self, df: pd.DataFrame) -> np.ndarray:
        high = np.zeros(len(df), dtype=int)
        for feature, fn in self.HIGH_RULES.items():
            high |= df[feature].apply(fn).astype(int).values

        medium_count = np.zeros(len(df), dtype=int)
        for feature, fn in self.MEDIUM_RULES.items():
            medium_count += df[feature].apply(fn).astype(int).values

        return ((high >= 1) | (medium_count >= 2)).astype(int)

    def evaluate(self, df: pd.DataFrame) -> dict:
        y_true = df[LABEL_COLUMN].values
        y_pred = self.predict(df)
        tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        return {
            "model_name": self.name,
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "false_positive_rate": round(float(fpr), 4),
            "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 4),
            "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
        }
