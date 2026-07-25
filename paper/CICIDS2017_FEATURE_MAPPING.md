# CICIDS2017 Feature Mapping

Purpose: Document the semantic proxy mapping from CICIDS2017 network-flow features to the project's ten DevSecOps pipeline telemetry features.

Important: CICIDS2017 does not natively represent CI/CD, container-build, or Kubernetes audit telemetry. The mapping enables an external-domain robustness benchmark, not operational equivalence.

Implementation: `prototype/cicids_adapter.py` → `map_cicids_to_pipeline_features()`.

Binary labels: After stripping whitespace, any `Label` / ` Label` value whose uppercased form is not exactly `BENIGN` is mapped to `is_threat=1`; `BENIGN` → `0`. Unknown / malformed labels are not forced to benign under this rule (they become threats). Empty labels become the string `"nan"` / empty and are treated as non-benign if not equal to `BENIGN`.

---

## Mapping table

| Project feature | CICIDS2017 source feature(s) | Transformation | Expected range (post-map) | Limitations | Transfer-validity concern |
|-----------------|------------------------------|----------------|---------------------------|-------------|---------------------------|
| `build_duration_sec` | `Flow Duration` | `clip(duration / 1e6, 0, 7200)` as int | 0–7200 | Duration is packet-flow time (µs), not CI build wall-clock | High — different semantics |
| `failed_steps` | `RST Flag Count` | `clip(RST, 0, 10)` as int | 0–10 | RST flags ≠ failed pipeline stages | High |
| `commit_frequency_24h` | `Flow Packets/s` | `clip(round(pps  10), 0, 60)` | 0–60 | Packet rate is not commit cadence | High |
| `privilege_escalation_attempts` | `SYN Flag Count` | `clip(round(SYN / 3), 0, 5)` | 0–5 | SYN floods ≠ privilege escalation | High |
| `container_scan_critical` | `CWE Flag Count` + `ECE Flag Count` | `clip(CWE + ECE, 0, 10)` | 0–10 | TCP flags ≠ CVE critical counts | High |
| `network_egress_mb` | `Total Length of Fwd Packets`, `Flow Bytes/s` | `clip(fwd_bytes/(1024²) + flow_bytes_s/5000, 0, 5000)` | 0–5000 | Closest semantic analogue (volume/rate) | Moderate |
| `api_calls_per_min` | `Fwd Packets/s` + `Bwd Packets/s` | `clip(round((fwd+bwd)60), 0, 500)` | 0–500 | Packet rate ≠ K8s API call rate | High |
| `rbac_violations` | `URG Flag Count`, `Down/Up Ratio` | `clip(URG + 1[down_up>0.8], 0, 6)` | 0–6 | No RBAC concept in flows | High |
| `secrets_exposure_score` | `Destination Port` | Heuristic: base 0.05 (≤1024) or 0.35 (>1024); +0.25 for ports in {21,22,23,3389,445,3306,5432}; clip [0,1] | 0–1 | Port exposure ≠ secrets leakage score | High |
| `off_hours_activity` | `Idle Mean` | `1` if idle_mean > median(idle_mean) else `0` | 0/1 | Relative idle vs time-of-day off-hours | High — uses full-sample median |

### Missing / non-derivable DevSecOps concepts

The following operational signals have no native CICIDS column and are only approximated above: CI failed stages, commit bursts, RBAC policy violations, container CVE severity, secrets scanners, Kubernetes API semantics, and true off-hours business calendars.

### Missing-value / infinite handling

`_safe_numeric()`: coerce to numeric; replace `±inf` with NaN; fill remaining NaN with `0`. Leading spaces in CICIDS column names are handled by dual-key lookups (`" Flow Duration"` / `"Flow Duration"`).

### Sampling in the adapter

- Manual/download path reads up to `MAX_RAW_ROWS=25000`, then samples `SAMPLE_ROWS=8000` with `random_state=42`.
- This is row-level random sampling, not day-stratified sampling across all CICIDS days.

### Transfer-experiment interpretation

Because nearly every feature is a lossy semantic proxy, poor simulated→CICIDS transfer performance is an expected and publishable outcome: it indicates incomplete feature alignment and domain shift, not necessarily a defective classifier on native CICIDS features.

---

Derived from code inspection of `cicids_adapter.py` (2026-07-25). Update after any mapping-code change.
