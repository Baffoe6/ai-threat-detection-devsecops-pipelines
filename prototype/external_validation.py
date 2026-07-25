"""
External validation on CICIDS2017 mapped to pipeline features.

Experiments:
  1. Native (binary): train/test XGBoost on mapped CICIDS2017 (80/20 stratified)
  2. Transfer (binary): train on simulated DevSecOps, test on CICIDS2017 mapped
  3. Native (multiclass): XGBoost across canonical CICIDS2017 attack categories
     (only when the full eight-file MachineLearningCSV dataset is present)

Also computes McNemar's significance test (XGBoost vs rule-based SOC baseline)
on the shared native test partition.

Paper relevance: Section V-G (External Validation).
"""

import logging
import time
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import binomtest, chi2
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

from baselines import RuleBasedBaseline
from cicids_adapter import get_cicids_metadata, load_mapped_cicids
from config import FEATURE_COLUMNS, LABEL_COLUMN, RANDOM_SEED, TEST_SIZE, XGBOOST_PARAMS

logger = logging.getLogger(__name__)

# Multiclass config derived from the existing binary XGBoost hyperparameters.
# Binary-only keys (scale_pos_weight, binary eval_metric) are removed; core
# capacity settings (trees, depth, learning rate, seed) are preserved unchanged.
_MULTICLASS_XGBOOST_PARAMS = {
    k: v for k, v in XGBOOST_PARAMS.items() if k not in ("scale_pos_weight", "eval_metric")
}
_MULTICLASS_XGBOOST_PARAMS.update({"objective": "multi:softprob", "eval_metric": "mlogloss"})


def _evaluate_split(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
) -> dict[str, Any]:
    """Train XGBoost on a split and return extended binary metrics."""
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    model = XGBClassifier(**XGBOOST_PARAMS)
    t0 = time.perf_counter()
    model.fit(X_train_s, y_train)
    train_time = time.perf_counter() - t0

    t1 = time.perf_counter()
    y_pred = model.predict(X_test_s)
    infer_total = time.perf_counter() - t1
    y_score = model.predict_proba(X_test_s)[:, 1]

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "mcc": round(float(matthews_corrcoef(y_test, y_pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_score)), 4),
        "pr_auc": round(float(average_precision_score(y_test, y_score)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "threshold": 0.5,
        "train_size": int(len(y_train)),
        "test_size": int(len(y_test)),
        "n_benign_test": int((y_test == 0).sum()),
        "n_attack_test": int((y_test == 1).sum()),
        "train_time_sec": round(float(train_time), 3),
        "inference_ms_per_event": round(float(infer_total / max(len(y_test), 1) * 1000), 4),
        # keep the fitted objects for downstream McNemar (not serialised)
        "_model": model,
        "_scaler": scaler,
        "_X_test": X_test_s,
        "_y_test": y_test,
    }


def _mcnemar(y_true: np.ndarray, pred_a: np.ndarray, pred_b: np.ndarray) -> dict[str, Any]:
    """
    Paired McNemar's test on the discordant predictions of two classifiers.

    Uses the exact binomial test when the discordant count is small (<25),
    otherwise the chi-square statistic with continuity correction.
    """
    y_true = np.asarray(y_true)
    a_correct = np.asarray(pred_a) == y_true
    b_correct = np.asarray(pred_b) == y_true

    both_correct = int(np.sum(a_correct & b_correct))
    a_only = int(np.sum(a_correct & ~b_correct))  # a correct, b wrong
    b_only = int(np.sum(~a_correct & b_correct))  # a wrong, b correct
    both_wrong = int(np.sum(~a_correct & ~b_correct))

    n_discordant = a_only + b_only
    table = [[both_correct, a_only], [b_only, both_wrong]]

    if n_discordant == 0:
        return {
            "contingency_table": table,
            "contingency_legend": {
                "table[0][0]": "both_correct",
                "table[0][1]": "a_correct_b_wrong",
                "table[1][0]": "a_wrong_b_correct",
                "table[1][1]": "both_wrong",
            },
            "discordant_pairs": 0,
            "statistic": 0.0,
            "p_value": 1.0,
            "method": "no_discordant_pairs",
            "significance_threshold": 0.05,
            "significant": False,
            "interpretation": "No discordant predictions; test not informative.",
        }

    if n_discordant < 25:
        method = "exact_binomial"
        p_value = float(binomtest(min(a_only, b_only), n_discordant, 0.5).pvalue)
        statistic = float(min(a_only, b_only))
    else:
        method = "chi2_continuity_corrected"
        statistic = float((abs(a_only - b_only) - 1) ** 2 / n_discordant)
        p_value = float(chi2.sf(statistic, 1))

    significant = p_value < 0.05
    return {
        "contingency_table": table,
        "contingency_legend": {
            "table[0][0]": "both_correct",
            "table[0][1]": "a_correct_b_wrong",
            "table[1][0]": "a_wrong_b_correct",
            "table[1][1]": "both_wrong",
        },
        "discordant_pairs": n_discordant,
        "statistic": round(statistic, 4),
        "p_value": p_value,
        "method": method,
        "significance_threshold": 0.05,
        "significant": bool(significant),
    }


# Public alias for reuse by the simulated hold-out significance tests.
mcnemar_test = _mcnemar


def _multiclass_native(cicids: pd.DataFrame) -> dict[str, Any]:
    """XGBoost multiclass evaluation across canonical CICIDS2017 attack categories."""
    y_raw = cicids["attack_category"].astype(str).values
    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    X = cicids[FEATURE_COLUMNS].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, random_state=RANDOM_SEED, stratify=y
    )
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    model = XGBClassifier(**_MULTICLASS_XGBOOST_PARAMS)
    t0 = time.perf_counter()
    model.fit(X_train_s, y_train)
    train_time = time.perf_counter() - t0
    y_pred = model.predict(X_test_s)

    classes = list(le.classes_)
    macro = precision_recall_fscore_support(y_test, y_pred, average="macro", zero_division=0)
    weighted = precision_recall_fscore_support(y_test, y_pred, average="weighted", zero_division=0)
    per_p, per_r, per_f, per_s = precision_recall_fscore_support(
        y_test, y_pred, labels=list(range(len(classes))), zero_division=0
    )

    per_class = {}
    for i, cls in enumerate(classes):
        per_class[cls] = {
            "precision": round(float(per_p[i]), 4),
            "recall": round(float(per_r[i]), 4),
            "f1_score": round(float(per_f[i]), 4),
            "support": int(per_s[i]),
        }

    cm = confusion_matrix(y_test, y_pred, labels=list(range(len(classes)))).tolist()

    return {
        "description": "XGBoost multiclass across canonical CICIDS2017 attack categories",
        "classifier": "XGBClassifier(multi:softprob)",
        "hyperparameters": _MULTICLASS_XGBOOST_PARAMS,
        "n_classes": len(classes),
        "class_labels": classes,
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "mcc": round(float(matthews_corrcoef(y_test, y_pred)), 4),
        "macro_precision": round(float(macro[0]), 4),
        "macro_recall": round(float(macro[1]), 4),
        "macro_f1": round(float(macro[2]), 4),
        "weighted_precision": round(float(weighted[0]), 4),
        "weighted_recall": round(float(weighted[1]), 4),
        "weighted_f1": round(float(weighted[2]), 4),
        "per_class": per_class,
        "confusion_matrix": cm,
        "train_size": int(len(y_train)),
        "test_size": int(len(y_test)),
        "train_time_sec": round(float(train_time), 3),
    }


def run_external_validation(simulated_df: pd.DataFrame, refresh_cicids: bool = True) -> dict[str, Any]:
    """Run native (binary + multiclass), transfer, and significance testing."""
    cicids = load_mapped_cicids(refresh=refresh_cicids)
    cicids_meta = get_cicids_metadata()
    data_source = cicids_meta.get("data_source", "unknown")
    full_mode = data_source == "full_machinelearningcsv"

    X_c = cicids[FEATURE_COLUMNS].values
    y_c = cicids[LABEL_COLUMN].values

    # --- Experiment 1: Native binary CICIDS2017 (train & test on mapped flows) ---
    X_train, X_test, y_train, y_test = train_test_split(
        X_c, y_c, test_size=TEST_SIZE, random_state=RANDOM_SEED, stratify=y_c
    )
    native_xgb = _evaluate_split(X_train, y_train, X_test, y_test)

    # Rule baseline on the FULL mapped set (reported) ...
    native_rule_full = RuleBasedBaseline().evaluate(cicids)
    # ... and on the SAME native test partition (for a fair paired McNemar test).
    _, cicids_test = train_test_split(
        cicids, test_size=TEST_SIZE, random_state=RANDOM_SEED, stratify=y_c
    )
    rule = RuleBasedBaseline()
    rule_test_pred = rule.predict(cicids_test)
    xgb_test_pred = native_xgb["_model"].predict(native_xgb["_X_test"])
    y_test_shared = cicids_test[LABEL_COLUMN].values

    mcnemar_xgb_vs_rule = _mcnemar(y_test_shared, xgb_test_pred, rule_test_pred)
    mcnemar_xgb_vs_rule["comparison"] = "xgboost_vs_rule_baseline"
    mcnemar_xgb_vs_rule["dataset"] = "cicids2017_native_test_partition"
    mcnemar_xgb_vs_rule["test_size"] = int(len(y_test_shared))
    mcnemar_xgb_vs_rule["interpretation"] = (
        "XGBoost and the rule baseline differ significantly on CICIDS2017"
        if mcnemar_xgb_vs_rule["significant"]
        else "No significant difference detected on CICIDS2017"
    )

    # --- Experiment 2: Transfer (train simulated, test full CICIDS2017 mapped) ---
    X_sim = simulated_df[FEATURE_COLUMNS].values
    y_sim = simulated_df[LABEL_COLUMN].values
    transfer = _evaluate_split(X_sim, y_sim, X_c, y_c)

    # --- Experiment 3: Native multiclass (full dataset only) ---
    multiclass = None
    if full_mode and "attack_category" in cicids.columns and cicids["attack_category"].nunique() > 2:
        logger.info("Running multiclass CICIDS2017 evaluation (%d categories)...", cicids["attack_category"].nunique())
        multiclass = _multiclass_native(cicids)

    attack_breakdown = (
        cicids[cicids[LABEL_COLUMN] == 1]["source_label"].value_counts().head(15).to_dict()
    )
    category_breakdown = (
        cicids["attack_category"].value_counts().to_dict()
        if "attack_category" in cicids.columns
        else {}
    )
    day_breakdown = (
        cicids["source_day"].value_counts().to_dict() if "source_day" in cicids.columns else {}
    )

    # Strip private fitted objects before serialisation.
    def _clean(d: dict) -> dict:
        return {k: v for k, v in d.items() if not k.startswith("_")}

    results = {
        "dataset": "CICIDS2017 (mapped to pipeline features)",
        "data_source": data_source,
        "evaluation_mode": "full_dataset" if full_mode else "single_file_or_fallback",
        "source_file": cicids_meta.get("source_file"),
        "files_loaded": cicids_meta.get("files_loaded"),
        "mapped_rows": int(len(cicids)),
        "n_benign": int((y_c == 0).sum()),
        "n_attack": int((y_c == 1).sum()),
        "threat_rate": round(float(cicids[LABEL_COLUMN].mean()), 4),
        "attack_labels": attack_breakdown,
        "attack_category_distribution": category_breakdown,
        "source_day_distribution": day_breakdown,
        "native_cicids2017": {
            "description": "Train XGBoost on 80% CICIDS2017 mapped, test on 20% (binary)",
            "xgboost": _clean(native_xgb),
            "rule_baseline": {
                k: native_rule_full[k]
                for k in ("f1_score", "mcc", "false_positive_rate", "precision", "recall")
            },
        },
        "native_multiclass_cicids2017": multiclass,
        "transfer_simulated_to_cicids": {
            "description": "Train XGBoost on simulated DevSecOps, test on full CICIDS2017 mapped (binary)",
            "xgboost": _clean(transfer),
        },
        "significance_tests": {
            "mcnemar_xgboost_vs_rule_baseline_cicids": mcnemar_xgb_vs_rule,
        },
    }

    logger.info(
        "CICIDS2017 [%s] native XGB F1=%.3f | transfer F1=%.3f | multiclass macro-F1=%s",
        data_source,
        native_xgb["f1_score"],
        transfer["f1_score"],
        f"{multiclass['macro_f1']:.3f}" if multiclass else "n/a",
    )
    return results
