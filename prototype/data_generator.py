"""
Simulated DevSecOps pipeline telemetry generator.

Generates labeled cybersecurity event data representing normal CI/CD
operations and cloud-native threat scenarios aligned with MITRE ATT&CK
techniques. Includes benign outliers, stealthy threats, and feature noise
to produce realistic class overlap for publication-grade evaluation.

Paper relevance: Section III (Methodology) — Dataset Construction.
"""

import logging
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

from config import (
    ANOMALY_RATIO,
    BENIGN_OUTLIER_RATIO,
    DATASETS_DIR,
    FEATURE_COLUMNS,
    FEATURE_NOISE_STD,
    LABEL_COLUMN,
    N_SAMPLES,
    RANDOM_SEED,
    STEALTHY_THREAT_RATIO,
)

logger = logging.getLogger(__name__)

# MITRE ATT&CK technique labels for threat events (for paper traceability)
THREAT_SCENARIOS = {
    "T1059": "Command and Scripting Interpreter abuse in CI runner",
    "T1610": "Deploy malicious container image",
    "T1552": "Unsecured credentials in pipeline logs",
    "T1078": "Valid accounts — compromised service token",
    "T1048": "Exfiltration over alternative protocol",
}

# Single-feature spikes applied to benign rows (simulates noisy but legitimate ops)
BENIGN_SPIKE_PROFILES = {
    "long_build": {"build_duration_sec": (1200, 2800)},
    "flaky_pipeline": {"failed_steps": (2, 4)},
    "release_burst": {"commit_frequency_24h": (18, 35)},
    "noisy_scanner": {"container_scan_critical": (1, 3)},
    "large_artifact": {"network_egress_mb": (200, 450)},
    "k8s_reconcile": {"api_calls_per_min": (90, 180)},
    "policy_drift": {"rbac_violations": (1, 2)},
    "low_secrets_noise": {"secrets_exposure_score": (0.18, 0.32)},
    "on_call_deploy": {"off_hours_activity": (1, 1)},
}


def _generate_normal_events(n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Generate baseline benign DevSecOps pipeline telemetry."""
    return pd.DataFrame(
        {
            "build_duration_sec": rng.integers(60, 900, size=n),
            "failed_steps": rng.poisson(0.3, size=n),
            "commit_frequency_24h": rng.integers(1, 15, size=n),
            "privilege_escalation_attempts": rng.poisson(0.05, size=n),
            "container_scan_critical": rng.poisson(0.1, size=n),
            "network_egress_mb": rng.exponential(50, size=n).round(2),
            "api_calls_per_min": rng.integers(5, 80, size=n),
            "rbac_violations": rng.poisson(0.02, size=n),
            "secrets_exposure_score": rng.uniform(0, 0.15, size=n).round(3),
            "off_hours_activity": rng.binomial(1, 0.08, size=n),
            LABEL_COLUMN: 0,
            "mitre_technique": "benign",
            "event_subtype": "benign",
            "pipeline_id": [f"pipe-{i:05d}" for i in range(n)],
        }
    )


def _generate_threat_events(n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Generate anomalous events representing cloud-native attack patterns."""
    techniques = list(THREAT_SCENARIOS.keys())
    assigned = rng.choice(techniques, size=n)

    df = pd.DataFrame(
        {
            "build_duration_sec": rng.integers(900, 3600, size=n),
            "failed_steps": rng.integers(2, 8, size=n),
            "commit_frequency_24h": rng.integers(20, 60, size=n),
            "privilege_escalation_attempts": rng.integers(1, 5, size=n),
            "container_scan_critical": rng.integers(2, 10, size=n),
            "network_egress_mb": rng.exponential(500, size=n).round(2),
            "api_calls_per_min": rng.integers(100, 400, size=n),
            "rbac_violations": rng.integers(1, 6, size=n),
            "secrets_exposure_score": rng.uniform(0.4, 1.0, size=n).round(3),
            "off_hours_activity": rng.binomial(1, 0.75, size=n),
            LABEL_COLUMN: 1,
            "mitre_technique": assigned,
            "event_subtype": "threat",
            "pipeline_id": [f"pipe-threat-{i:05d}" for i in range(n)],
        }
    )
    return df


def _apply_benign_outliers(df: pd.DataFrame, ratio: float, rng: np.random.Generator) -> pd.DataFrame:
    """
    Elevate a single feature on a subset of benign rows.

    Mimics legitimate operational spikes that can confuse rule-based alerts.
    """
    benign_mask = df[LABEL_COLUMN] == 0
    benign_indices = df.index[benign_mask].to_numpy()
    n_outliers = int(len(benign_indices) * ratio)
    if n_outliers == 0:
        return df
    chosen = rng.choice(benign_indices, size=n_outliers, replace=False)
    profile_names = list(BENIGN_SPIKE_PROFILES.keys())

    for idx in chosen:
        profile = BENIGN_SPIKE_PROFILES[rng.choice(profile_names)]
        feature = next(iter(profile))
        low, high = profile[feature]
        if low == high:
            df.at[idx, feature] = low
        elif isinstance(low, float):
            df.at[idx, feature] = round(rng.uniform(low, high), 3)
        else:
            df.at[idx, feature] = rng.integers(low, high + 1)
        df.at[idx, "event_subtype"] = "benign_outlier"

    return df


def _apply_stealthy_threats(df: pd.DataFrame, ratio: float, rng: np.random.Generator) -> pd.DataFrame:
    """
    Partially mask threat signals so some attacks resemble benign traffic.

    Models must combine multiple weak signals rather than rely on one threshold.
    """
    threat_mask = df[LABEL_COLUMN] == 1
    threat_indices = df.index[threat_mask].to_numpy()
    n_stealthy = int(len(threat_indices) * ratio)
    if n_stealthy == 0:
        return df
    chosen = rng.choice(threat_indices, size=n_stealthy, replace=False)

    for idx in chosen:
        # Pull 3–5 features toward benign ranges while retaining threat label
        features_to_mask = rng.choice(FEATURE_COLUMNS, size=rng.integers(3, 6), replace=False)
        for feature in features_to_mask:
            if feature == "build_duration_sec":
                df.at[idx, feature] = rng.integers(120, 850)
            elif feature == "failed_steps":
                df.at[idx, feature] = rng.integers(0, 2)
            elif feature == "commit_frequency_24h":
                df.at[idx, feature] = rng.integers(2, 14)
            elif feature == "privilege_escalation_attempts":
                df.at[idx, feature] = rng.integers(0, 2)
            elif feature == "container_scan_critical":
                df.at[idx, feature] = rng.integers(0, 2)
            elif feature == "network_egress_mb":
                df.at[idx, feature] = round(rng.exponential(60), 2)
            elif feature == "api_calls_per_min":
                df.at[idx, feature] = rng.integers(8, 75)
            elif feature == "rbac_violations":
                df.at[idx, feature] = rng.integers(0, 1)
            elif feature == "secrets_exposure_score":
                df.at[idx, feature] = round(rng.uniform(0.05, 0.25), 3)
            elif feature == "off_hours_activity":
                df.at[idx, feature] = rng.binomial(1, 0.15)
        df.at[idx, "event_subtype"] = "stealthy_threat"

    return df


def _apply_feature_noise(df: pd.DataFrame, noise_std: float, rng: np.random.Generator) -> pd.DataFrame:
    """Add multiplicative Gaussian noise to numeric features."""
    for col in FEATURE_COLUMNS:
        noise = rng.normal(1.0, noise_std, size=len(df))
        values = df[col].astype(float) * noise
        if col in ("network_egress_mb", "secrets_exposure_score"):
            df[col] = np.clip(values.round(3), 0, None)
        elif col == "off_hours_activity":
            df[col] = (values > 0.5).astype(int)
        else:
            df[col] = np.clip(values.round(0), 0, None).astype(int)
    return df


def generate_dataset(
    n_samples: int = N_SAMPLES,
    anomaly_ratio: float = ANOMALY_RATIO,
    seed: int = RANDOM_SEED,
    benign_outlier_ratio: float = BENIGN_OUTLIER_RATIO,
    stealthy_threat_ratio: float = STEALTHY_THREAT_RATIO,
    feature_noise_std: float = FEATURE_NOISE_STD,
) -> pd.DataFrame:
    """
    Build a mixed normal/threat dataset with realistic class overlap.

    Returns a DataFrame with feature columns, binary label, MITRE tag,
    event subtype, and synthetic pipeline identifiers.
    """
    rng = np.random.default_rng(seed)
    n_threat = int(n_samples * anomaly_ratio)
    n_normal = n_samples - n_threat

    normal = _generate_normal_events(n_normal, rng)
    threat = _generate_threat_events(n_threat, rng)

    df = pd.concat([normal, threat], ignore_index=True)
    df = _apply_benign_outliers(df, benign_outlier_ratio, rng)
    df = _apply_stealthy_threats(df, stealthy_threat_ratio, rng)
    df = _apply_feature_noise(df, feature_noise_std, rng)
    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)

    base_time = datetime(2025, 1, 1)
    df["timestamp"] = [
        (base_time + timedelta(minutes=int(i * 3.7))).isoformat()
        for i in range(len(df))
    ]

    n_outliers = (df["event_subtype"] == "benign_outlier").sum()
    n_stealthy = (df["event_subtype"] == "stealthy_threat").sum()
    logger.info(
        "Generated dataset: %d samples (%d normal, %d threat, %.1f%% anomaly rate)",
        len(df),
        n_normal,
        n_threat,
        100 * anomaly_ratio,
    )
    logger.info(
        "Overlap injection: %d benign outliers (%.1f%%), %d stealthy threats (%.1f%%)",
        n_outliers,
        100 * n_outliers / max(n_normal, 1),
        n_stealthy,
        100 * n_stealthy / max(n_threat, 1),
    )
    return df


def save_dataset(df: pd.DataFrame, filename: str = "devsecops_pipeline_logs.csv") -> Path:
    """Persist dataset to prototype/datasets/ for reproducible experiments."""
    DATASETS_DIR.mkdir(parents=True, exist_ok=True)
    output_path = DATASETS_DIR / filename
    df.to_csv(output_path, index=False)
    logger.info("Dataset saved to %s", output_path)
    return output_path


def load_dataset(filename: str = "devsecops_pipeline_logs.csv") -> pd.DataFrame:
    """Load a previously generated dataset."""
    path = DATASETS_DIR / filename
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {path}. Run data_generator.py first."
        )
    return pd.read_csv(path)


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
    dataset = generate_dataset()
    path = save_dataset(dataset)
    print(f"\nDataset ready: {path}")
    print(f"Shape: {dataset.shape}")
    print(f"Threat rate: {dataset[LABEL_COLUMN].mean():.2%}")
    print(f"Benign outliers: {(dataset['event_subtype'] == 'benign_outlier').sum()}")
    print(f"Stealthy threats: {(dataset['event_subtype'] == 'stealthy_threat').sum()}")
    print("\nFeature summary (first 5 rows):")
    print(dataset[FEATURE_COLUMNS + [LABEL_COLUMN, "event_subtype"]].head())
