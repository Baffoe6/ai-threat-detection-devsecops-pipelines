"""
Experiment runner: generate data, train models, evaluate, and report.

Usage:
    python train_evaluate.py

Paper relevance: Section IV (Experimental Setup) and Section V (Results).
"""

import json
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import numpy as np
from sklearn.model_selection import train_test_split

from baselines import RuleBasedBaseline
from config import LABEL_COLUMN, RANDOM_SEED, RESULTS_DIR, TEST_SIZE
from data_generator import generate_dataset, load_dataset, save_dataset
from detector import ThreatDetector, save_results
from explainability import generate_shap_analysis
from external_validation import mcnemar_test, run_external_validation
from publication_eval import (
    embed_verification,
    run_ablation_study,
    run_cross_validation,
    save_publication_results,
)
from visualize_results import generate_all_figures

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(
            Path(__file__).resolve().parent / "logs" / "experiment.log",
            mode="a",
        ),
    ],
)
logger = logging.getLogger(__name__)


def _benchmark_inference(detector: ThreatDetector, df) -> float:
    """Mean single-event inference latency in milliseconds (XGBoost)."""
    from config import FEATURE_COLUMNS

    row = df.iloc[0]
    features = {col: float(row[col]) for col in FEATURE_COLUMNS}
    start = time.perf_counter()
    for _ in range(500):
        detector.predict_single(features, model_name="xgboost")
    return (time.perf_counter() - start) / 500 * 1000


def _simulated_significance(detector: ThreatDetector, df) -> dict:
    """McNemar tests on the simulated hold-out (XGB vs rule, RF vs XGB)."""
    # Reproduce the detector's stratified test partition to align rule predictions.
    y = df[LABEL_COLUMN].values
    _, df_test = train_test_split(
        df, test_size=TEST_SIZE, random_state=RANDOM_SEED, stratify=y
    )
    y_true = detector.get_test_labels()
    xgb_pred = detector.get_test_predictions("xgboost")
    rf_pred = detector.get_test_predictions("random_forest")
    rule_pred = RuleBasedBaseline().predict(df_test)

    xgb_vs_rule = mcnemar_test(y_true, xgb_pred, rule_pred)
    xgb_vs_rule.update(
        {"comparison": "xgboost_vs_rule_baseline", "dataset": "simulated_holdout",
         "test_size": int(len(y_true)),
         "interpretation": (
             "XGBoost differs significantly from the rule baseline"
             if xgb_vs_rule["significant"] else "No significant difference detected")}
    )
    rf_vs_xgb = mcnemar_test(y_true, rf_pred, xgb_pred)
    rf_vs_xgb.update(
        {"comparison": "random_forest_vs_xgboost", "dataset": "simulated_holdout",
         "test_size": int(len(y_true)),
         "interpretation": (
             "Random Forest and XGBoost differ significantly"
             if rf_vs_xgb["significant"] else "No significant difference detected")}
    )
    return {"mcnemar_xgboost_vs_rule_simulated": xgb_vs_rule,
            "mcnemar_rf_vs_xgboost_simulated": rf_vs_xgb}


def run_experiment(regenerate: bool = True) -> None:
    """End-to-end publication experiment pipeline."""
    if regenerate:
        logger.info("Step 1/10 — Generating simulated DevSecOps dataset...")
        df = generate_dataset()
        save_dataset(df)
    else:
        logger.info("Step 1/10 — Loading existing dataset...")
        df = load_dataset()

    logger.info("Step 2/10 — Training detection models...")
    detector = ThreatDetector()
    detector.train(df)

    logger.info("Step 3/10 — Hold-out test evaluation...")
    results = detector.evaluate_all()
    holdout_payload = [r.to_dict() for r in results]

    logger.info("Step 4/10 — Rule-based baseline evaluation...")
    baseline = RuleBasedBaseline().evaluate(df)

    logger.info("Step 5/10 — 5-fold cross-validation...")
    cv_results = run_cross_validation(df)

    logger.info("Step 6/10 — Ablation study (3 overlap configurations)...")
    ablation = run_ablation_study()

    logger.info("Step 7/10 — CICIDS2017 external validation (refresh mapped data)...")
    external = run_external_validation(df, refresh_cicids=True)

    logger.info("Step 8/10 — SHAP explainability analysis...")
    shap_results = generate_shap_analysis(detector, df)

    logger.info("Step 9/10 — Saving model, metrics, and significance tests...")
    inference_ms = _benchmark_inference(detector, df)
    model_path = detector.save()
    save_results(results)

    # Significance testing: simulated hold-out + CICIDS (from external results).
    significance = _simulated_significance(detector, df)
    significance.update(external.get("significance_tests", {}))
    (RESULTS_DIR / "significance_tests.json").write_text(json.dumps(significance, indent=2))
    logger.info("Significance tests saved to %s", RESULTS_DIR / "significance_tests.json")

    # Write publication metrics BEFORE figures so CICIDS/CV/ablation figures
    # reflect the current run; defer verification until figures exist.
    save_publication_results(
        holdout_payload,
        cv_results,
        ablation,
        baseline,
        inference_ms,
        external,
        shap_results,
        model_path=model_path,
        run_verify=False,
        extra={"significance_tests": significance},
    )

    logger.info("Step 10/10 — Generating figures and verifying artifact consistency...")
    figure_paths = generate_all_figures(detector=detector, df=df)
    verification = embed_verification()

    xgb_cv = next(c for c in cv_results if c["model_name"] == "xgboost")
    native_cicids = external["native_cicids2017"]["xgboost"]
    transfer_cicids = external["transfer_simulated_to_cicids"]["xgboost"]

    print("\n" + "=" * 70)
    print("PUBLICATION EXPERIMENT RESULTS — DevSecOps Threat Detection")
    print("=" * 70)
    print(f"Dataset size: {len(df)} events | Threat rate: {df['is_threat'].mean():.2%}")
    print(f"Inference latency (XGBoost): {inference_ms:.2f} ms/event\n")

    print("HOLD-OUT TEST (simulated, 80/20 split)")
    header = f"{'Model':<22} {'F1':>7} {'MCC':>7} {'AUC':>7} {'FPR':>7}"
    print(header)
    print("-" * len(header))
    for r in results:
        print(
            f"{r.model_name:<22} {r.f1:>7.3f} {r.mcc:>7.3f} "
            f"{r.roc_auc:>7.3f} {r.false_positive_rate:>7.3f}"
        )

    print(f"\nRule baseline — F1={baseline['f1_score']:.3f}, FPR={baseline['false_positive_rate']:.3f}")
    print(f"\n5-FOLD CV (XGBoost): F1={xgb_cv['f1_score']:.3f}+/-{xgb_cv['f1_score_std']:.3f}")

    print(f"\nArtifact verification: {verification['status']}")
    if verification["issues"]:
        for issue in verification["issues"]:
            print(f"  - {issue}")

    print("\nEXTERNAL VALIDATION (CICIDS2017 mapped)")
    print(f"  Data source: {external.get('data_source', 'unknown')} | mode: {external.get('evaluation_mode', 'n/a')}")
    print(f"  Records: {external.get('mapped_rows', 0)} (benign={external.get('n_benign', 0)}, attack={external.get('n_attack', 0)})")
    print(f"  Native (train/test CICIDS):  F1={native_cicids['f1_score']:.3f}, AUC={native_cicids['roc_auc']:.3f}, PR-AUC={native_cicids.get('pr_auc', float('nan')):.3f}")
    print(f"  Transfer (sim train):        F1={transfer_cicids['f1_score']:.3f}, AUC={transfer_cicids['roc_auc']:.3f}")
    mc = external.get("native_multiclass_cicids2017")
    if mc:
        print(f"  Multiclass ({mc['n_classes']} classes): macro-F1={mc['macro_f1']:.3f}, weighted-F1={mc['weighted_f1']:.3f}, acc={mc['accuracy']:.3f}")

    print("\nSIGNIFICANCE TESTS (McNemar)")
    for key, t in significance.items():
        print(f"  {t.get('comparison', key)} [{t.get('dataset', '')}]: p={t['p_value']:.3e} ({t['method']}), significant={t['significant']}")

    print("\nSHAP TOP FEATURES (XGBoost)")
    for item in shap_results["top_features"]:
        print(f"  {item['feature']:<30} |SHAP|={item['mean_abs_shap']:.4f}")

    print("\nABLATION (XGBoost F1 vs Rule F1)")
    for row in ablation:
        print(
            f"  {row['config_name']:<18} XGB={row['xgboost_f1_mean']:.3f}  "
            f"Rule={row['rule_f1']:.3f}  delta={row['xgboost_f1_mean'] - row['rule_f1']:+.3f}"
        )

    print("\nArtifacts:")
    print("  results/publication_metrics.json")
    print("  results/shap_analysis.json")
    print(f"  paper/figures/ ({len(figure_paths)} figures incl. SHAP + CICIDS2017)")


if __name__ == "__main__":
    run_experiment(regenerate=True)
