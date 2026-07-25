"""
Central configuration for the AI threat detection prototype.

All tunable parameters live here so experiments remain reproducible
and can be cited in the research paper methodology section.
"""

from pathlib import Path

# --- Paths ---
PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROTOTYPE_ROOT = PROJECT_ROOT / "prototype"
DATASETS_DIR = PROTOTYPE_ROOT / "datasets"
LOGS_DIR = PROTOTYPE_ROOT / "logs"
MODELS_DIR = PROTOTYPE_ROOT / "models"
RESULTS_DIR = PROJECT_ROOT / "results"
FIGURES_DIR = PROJECT_ROOT / "paper" / "figures"

# --- Dataset generation ---
RANDOM_SEED = 42
N_SAMPLES = 5000          # Total simulated pipeline events
ANOMALY_RATIO = 0.08      # ~8% threat/anomaly rate (realistic for SOC data)

# Realism controls — introduce overlap between benign/threat classes
BENIGN_OUTLIER_RATIO = 0.18   # Benign events with one elevated feature (false-alarm risk)
STEALTHY_THREAT_RATIO = 0.30   # Threat events partially mimicking normal behavior
FEATURE_NOISE_STD = 0.08       # Multiplicative Gaussian noise on all numeric features

# --- Feature columns used by ML models ---
FEATURE_COLUMNS = [
    "build_duration_sec",
    "failed_steps",
    "commit_frequency_24h",
    "privilege_escalation_attempts",
    "container_scan_critical",
    "network_egress_mb",
    "api_calls_per_min",
    "rbac_violations",
    "secrets_exposure_score",
    "off_hours_activity",
]

LABEL_COLUMN = "is_threat"

# --- Train / test split ---
TEST_SIZE = 0.20
CV_FOLDS = 5

# --- Model hyperparameters (documented for paper reproducibility) ---
ISOLATION_FOREST_PARAMS = {
    "n_estimators": 200,
    "contamination": ANOMALY_RATIO,
    "random_state": RANDOM_SEED,
}

RANDOM_FOREST_PARAMS = {
    "n_estimators": 200,
    "max_depth": 12,
    "class_weight": "balanced",
    "random_state": RANDOM_SEED,
    "n_jobs": -1,
}

XGBOOST_PARAMS = {
    "n_estimators": 150,
    "max_depth": 6,
    "learning_rate": 0.1,
    "scale_pos_weight": 10,  # Approximate inverse of anomaly ratio
    "random_state": RANDOM_SEED,
    "eval_metric": "logloss",
}
