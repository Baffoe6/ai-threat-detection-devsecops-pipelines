# Threat Scenarios Evaluated

Section mapping: Methodology III-D (Threat Scenarios Evaluated)  
Author: Lord Kingsley Baffoe

---

## 1. Primary Threat Scenarios (MITRE ATT&CK)

Each simulated threat event is labeled with a MITRE technique and elevates multiple correlated pipeline features.

| ID | Technique | Scenario Description | Primary Feature Signals |
|----|-----------|-------------------|-------------------------|
| T1059 | Command and Scripting Interpreter | Malicious script injected into CI build runner | High `build_duration_sec`, elevated `failed_steps` |
| T1610 | Deploy Container | Backdoored container image pushed through pipeline | High `container_scan_critical` |
| T1552 | Unsecured Credentials | Secrets/tokens exposed in logs or artifacts | High `secrets_exposure_score` |
| T1078 | Valid Accounts | Compromised service account or pipeline token | High `off_hours_activity`, `api_calls_per_min` |
| T1048 | Exfiltration | Data exfiltration via build artifacts or runner egress | High `network_egress_mb` |

Distribution: Threat techniques are uniformly sampled across the threat class (~80 events each per 400-threat dataset at 8% rate).

---

## 2. Benign Operational Scenarios (Non-Threat)

Normal pipeline events follow statistical baselines (Poisson/exponential distributions):

| Scenario | Description | Typical Feature Pattern |
|----------|-------------|-------------------------|
| Standard build | Routine CI/CD run | Moderate duration, low failures |
| Routine deploy | Scheduled release | Normal commit frequency |
| Automated scan | Container scanner pass | Low critical CVE count |

---

## 3. Benign Outlier Scenarios (18% of Benign Class)

Single-feature spikes simulating legitimate operational anomalies that may trigger false alerts:

| Subtype | Real-World Cause | Spiked Feature |
|---------|------------------|----------------|
| `long_build` | Large compilation / integration test | `build_duration_sec` |
| `flaky_pipeline` | Intermittent infra failure | `failed_steps` |
| `release_burst` | Release-day commit surge | `commit_frequency_24h` |
| `noisy_scanner` | Non-exploitable CVE findings | `container_scan_critical` |
| `large_artifact` | Large binary/image push | `network_egress_mb` |
| `k8s_reconcile` | Controller reconciliation spike | `api_calls_per_min` |
| `policy_drift` | Temporary RBAC misconfiguration | `rbac_violations` |
| `low_secrets_noise` | Scanner false positive on secrets | `secrets_exposure_score` |
| `on_call_deploy` | Off-hours emergency release | `off_hours_activity` |

Purpose: Evaluate false positive resilience (rule baseline FPR=0.005 vs. XGBoost FPR=0.000 on simulated hold-out).

---

## 4. Stealthy Threat Scenarios (30% of Threat Class)

Attack events with 3–5 features masked toward benign ranges while retaining threat label:

| Characteristic | Description |
|----------------|-------------|
| Evasion goal | Mimic normal pipeline telemetry on individual features |
| Detection challenge | Requires multi-feature ML decision boundary |
| Observed impact | RF misses 3/80 threats; XGBoost misses 2/80 on hold-out test |

Purpose: Model stealthy insider or low-and-slow attacks that evade single-threshold rules.

---

## 5. External Validation Scenarios (CICIDS2017 Mapped)

When CICIDS2017 network flows are mapped to pipeline features:

| CICIDS2017 Label | Mapped Threat Class | Proxy Interpretation |
|------------------|---------------------|----------------------|
| BENIGN | 0 | Normal network/pipeline activity |
| DDoS (Friday Afternoon) | 1 | Volumetric abuse ≈ pipeline resource exhaustion |

Native XGBoost on the full mapped CICIDS2017 dataset (2,830,743 flows): binary F1=0.821 (ROC-AUC=0.987), multiclass macro-F1=0.620 (see `publication_metrics.json`).

---

## 6. Evaluation Coverage Summary

| Scenario Type | Count (approx.) | Label |
|---------------|-----------------|-------|
| Benign normal | ~3,772 | 0 |
| Benign outlier | ~828 | 0 |
| Standard threat | ~280 | 1 |
| Stealthy threat | ~120 | 1 |
| Total simulated | 5,000 | — |

---

Cross-reference: `prototype/data_generator.py` — `THREAT_SCENARIOS`, `BENIGN_SPIKE_PROFILES`
