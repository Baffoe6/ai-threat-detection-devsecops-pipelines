# Figure Captions (IEEE Format)

Use these captions when inserting figures into `main.tex` or the final submission.

---

Fig. 1. Confusion matrices for Isolation Forest, Random Forest, and XGBoost on the held-out test set (N=1,000 events, 20% split). Rows represent actual class; columns represent predicted class.

Fig. 2. Receiver operating characteristic (ROC) curves for all three ML models. XGBoost achieves the highest area under curve (AUC), indicating superior ranking of threat events at varying thresholds.

Fig. 3. Feature importance rankings for Random Forest and XGBoost. Elevated importance of `secrets_exposure_score`, `rbac_violations`, and `network_egress_mb` aligns with MITRE ATT&CK techniques T1552, privilege abuse, and T1048 exfiltration.

Fig. 4. Hold-out test performance comparison across precision, recall, and F1-score. False positive rates (FPR) annotated below chart.

Fig. 5. Feature distributions for benign vs. threat classes, illustrating intentional class overlap from benign outliers and stealthy threat injection.

Fig. 6. Five-fold stratified cross-validation F1-scores (mean ± standard deviation). Error bars reflect fold-level variance under class imbalance.

Fig. 7. Ablation study comparing rule-based baseline and XGBoost under three overlap configurations: clean separation, partial overlap, and full overlap (production-realistic).

Fig. 8. Matthews Correlation Coefficient (MCC) comparison including rule-based baseline. MCC is robust to class imbalance and is preferred over accuracy in security evaluation.

Fig. 9. Binary external validation on the full CICIDS2017 dataset (all eight MachineLearningCSV files; 2,830,743 flows) mapped to pipeline features. Native XGBoost achieves F1=0.821 (ROC-AUC=0.987); the rule baseline (F1=0.012) and transfer-from-simulated model (F1=0.182) both fail, documenting domain shift.

Fig. 9b. Per-class F1 for the nine-category CICIDS2017 multiclass model (macro-F1=0.620, weighted-F1=0.944). High-volume attacks are well separated; rare categories degrade macro-F1.

Fig. 9c. Row-normalised confusion matrix for the CICIDS2017 multiclass model. Minority categories (botnet, web attack, infiltration) collapse into the benign class under the ten-feature proxy mapping.

Fig. 10. SHAP summary plot (beeswarm) for XGBoost on simulated DevSecOps telemetry. Color indicates feature value; horizontal spread indicates impact on threat score.

Fig. 11. Mean |SHAP| bar chart. `secrets_exposure_score` dominates, aligning with MITRE T1552 credential exposure scenarios.

---

## File Mapping

| Figure | File |
|--------|------|
| Fig. 1 | `confusion_matrices.png` |
| Fig. 2 | `roc_curves.png` |
| Fig. 3 | `feature_importance.png` |
| Fig. 4 | `model_comparison.png` |
| Fig. 5 | `feature_distributions.png` |
| Fig. 6 | `cv_results.png` |
| Fig. 7 | `ablation_study.png` |
| Fig. 8 | `mcc_comparison.png` |
| Fig. 9 | `cicids2017_validation.png` |
| Fig. 9b | `cicids2017_multiclass.png` |
| Fig. 9c | `cicids2017_multiclass_confusion.png` |
| Fig. 10 | `shap_summary.png` |
| Fig. 11 | `shap_bar.png` |
