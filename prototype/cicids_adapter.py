"""
CICIDS2017 external validation adapter.

Downloads (or synthesizes fallback) network flow records from the
CICIDS2017 dataset [Sharafaldin et al.] and maps them to our ten
DevSecOps pipeline telemetry features via a documented semantic mapping.

Paper relevance: Section IV-B (External Validation Protocol).
"""

import json
import logging
import zipfile
from io import BytesIO
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

import numpy as np
import pandas as pd

from cicids_inventory import (
    build_inventory,
    canonical_attack_category,
    detect_full_dataset,
)
from config import DATASETS_DIR, FEATURE_COLUMNS, LABEL_COLUMN, RANDOM_SEED

logger = logging.getLogger(__name__)

CICIDS_DIR = DATASETS_DIR / "cicids2017"
MAPPED_PATH = DATASETS_DIR / "cicids2017_mapped.csv"
MAPPED_FULL_PATH = DATASETS_DIR / "cicids2017_mapped_full.csv"
METADATA_PATH = DATASETS_DIR / "cicids2017_metadata.json"

# Official UNB ISCX mirror — Friday Afternoon DDoS subset
# NOTE (2026-07-25): host iscxdownloads.cs.unb.ca currently NXDOMAIN on some networks.
# Prefer manual install of MachineLearningCSV from https://www.unb.ca/cic/datasets/ids-2017.html
# See paper/CICIDS2017_MANUAL_INSTALL.md
CICIDS_URL = (
    "https://iscxdownloads.cs.unb.ca/iscxdownloads/CICIDS2017/"
    "MachineLearningCSV/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)
MANUAL_CICIDS_FILENAME = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
MAX_RAW_ROWS = 25000
SAMPLE_ROWS = 8000

# Tracks provenance for publication_metrics.json
_last_data_source: str = "unknown"


def _safe_numeric(series: pd.Series) -> pd.Series:
    """Coerce CICIDS2017 inf/nan artifacts to finite floats."""
    return pd.to_numeric(series, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)


def _risk_port_score(port: pd.Series) -> pd.Series:
    """Map destination port to a [0,1] exposure score (non-standard/high ports = higher risk)."""
    port = _safe_numeric(port)
    score = np.where(port.to_numpy() > 1024, 0.35, 0.05)
    sensitive = port.isin([21, 22, 23, 3389, 445, 3306, 5432]).to_numpy()
    score = np.where(sensitive, score + 0.25, score)
    return pd.Series(np.clip(score, 0, 1), index=port.index)


def map_cicids_to_pipeline_features(raw: pd.DataFrame) -> pd.DataFrame:
    """
    Semantic feature mapping: CICIDS2017 flow statistics -> DevSecOps telemetry.

    Mapping is a proxy validation — network flows are translated to pipeline-
    analogous signals for cross-domain generalization testing.
    """
    label_col = " Label" if " Label" in raw.columns else "Label"
    labels = raw[label_col].astype(str).str.strip()
    is_threat = (labels.str.upper() != "BENIGN").astype(int)

    flow_duration = _safe_numeric(raw.get(" Flow Duration", raw.get("Flow Duration", 0)))
    fwd_packets = _safe_numeric(raw.get(" Total Fwd Packets", raw.get("Total Fwd Packets", 0)))
    fwd_bytes = _safe_numeric(raw.get(" Total Length of Fwd Packets", raw.get("Total Length of Fwd Packets", 0)))
    flow_bytes_s = _safe_numeric(raw.get(" Flow Bytes/s", raw.get("Flow Bytes/s", 0)))
    fwd_pps = _safe_numeric(raw.get(" Fwd Packets/s", raw.get("Fwd Packets/s", 0)))
    bwd_pps = _safe_numeric(raw.get(" Bwd Packets/s", raw.get("Bwd Packets/s", 0)))
    rst = _safe_numeric(raw.get(" RST Flag Count", raw.get("RST Flag Count", 0)))
    syn = _safe_numeric(raw.get(" SYN Flag Count", raw.get("SYN Flag Count", 0)))
    cwe = _safe_numeric(raw.get(" CWE Flag Count", raw.get("CWE Flag Count", 0)))
    ece = _safe_numeric(raw.get(" ECE Flag Count", raw.get("ECE Flag Count", 0)))
    urg = _safe_numeric(raw.get(" URG Flag Count", raw.get("URG Flag Count", 0)))
    down_up = _safe_numeric(raw.get(" Down/Up Ratio", raw.get("Down/Up Ratio", 0)))
    idle_mean = _safe_numeric(raw.get(" Idle Mean", raw.get("Idle Mean", 0)))
    dst_port = raw.get(" Destination Port", raw.get("Destination Port", 443))

    df = pd.DataFrame(
        {
            "build_duration_sec": np.clip(flow_duration / 1e6, 0, 7200).round(0).astype(int),
            "failed_steps": np.clip(rst, 0, 10).astype(int),
            "commit_frequency_24h": np.clip(
                (_safe_numeric(raw.get(" Flow Packets/s", raw.get("Flow Packets/s", 0))) * 10).round(0),
                0,
                60,
            ).astype(int),
            "privilege_escalation_attempts": np.clip(syn / 3, 0, 5).round(0).astype(int),
            "container_scan_critical": np.clip(cwe + ece, 0, 10).astype(int),
            "network_egress_mb": np.clip(fwd_bytes / (1024 * 1024) + flow_bytes_s / 5000, 0, 5000).round(3),
            "api_calls_per_min": np.clip((fwd_pps + bwd_pps) * 60, 0, 500).round(0).astype(int),
            "rbac_violations": np.clip(urg + (down_up > 0.8).astype(int), 0, 6).astype(int),
            "secrets_exposure_score": _risk_port_score(dst_port).round(3),
            "off_hours_activity": (idle_mean > idle_mean.median()).astype(int),
            LABEL_COLUMN: is_threat,
            "source_label": labels.values,
            "event_subtype": np.where(is_threat, "cicids_attack", "cicids_benign"),
        }
    )
    return df


def _generate_fallback_cicids_raw(n: int = SAMPLE_ROWS, seed: int = RANDOM_SEED) -> pd.DataFrame:
    """
    Fallback raw flow generator when CICIDS2017 download is unavailable.

    Mimics Friday DDoS afternoon statistics for offline/CI reproducibility.
    """
    rng = np.random.default_rng(seed)
    n_attack = int(n * 0.12)
    n_benign = n - n_attack

    benign = pd.DataFrame(
        {
            " Flow Duration": rng.exponential(1e5, n_benign),
            " Total Fwd Packets": rng.integers(1, 20, n_benign),
            " Total Length of Fwd Packets": rng.integers(500, 5000, n_benign),
            " Flow Bytes/s": rng.exponential(5e4, n_benign),
            " Flow Packets/s": rng.exponential(10, n_benign),
            " Fwd Packets/s": rng.exponential(8, n_benign),
            " Bwd Packets/s": rng.exponential(6, n_benign),
            " RST Flag Count": rng.poisson(0.1, n_benign),
            " SYN Flag Count": rng.poisson(0.2, n_benign),
            " CWE Flag Count": rng.poisson(0.05, n_benign),
            " ECE Flag Count": rng.poisson(0.05, n_benign),
            " URG Flag Count": rng.poisson(0.02, n_benign),
            " Down/Up Ratio": rng.uniform(0, 0.5, n_benign),
            " Idle Mean": rng.exponential(1e4, n_benign),
            " Destination Port": rng.choice([80, 443, 22, 8080], n_benign),
            " Label": "BENIGN",
        }
    )
    attack = pd.DataFrame(
        {
            " Flow Duration": rng.exponential(5e5, n_attack),
            " Total Fwd Packets": rng.integers(50, 500, n_attack),
            " Total Length of Fwd Packets": rng.integers(50000, 500000, n_attack),
            " Flow Bytes/s": rng.exponential(5e6, n_attack),
            " Flow Packets/s": rng.exponential(200, n_attack),
            " Fwd Packets/s": rng.exponential(180, n_attack),
            " Bwd Packets/s": rng.exponential(20, n_attack),
            " RST Flag Count": rng.poisson(1.5, n_attack),
            " SYN Flag Count": rng.poisson(3, n_attack),
            " CWE Flag Count": rng.poisson(0.5, n_attack),
            " ECE Flag Count": rng.poisson(0.5, n_attack),
            " URG Flag Count": rng.poisson(0.8, n_attack),
            " Down/Up Ratio": rng.uniform(0.5, 1.5, n_attack),
            " Idle Mean": rng.exponential(5e3, n_attack),
            " Destination Port": rng.choice([80, 443, 53, 9000], n_attack),
            " Label": "DDOS",
        }
    )
    return pd.concat([benign, attack], ignore_index=True).sample(frac=1, random_state=seed)


def get_cicids_metadata() -> dict:
    """Return CICIDS2017 data provenance for reproducibility reporting."""
    if METADATA_PATH.exists():
        return json.loads(METADATA_PATH.read_text())
    return {"data_source": _last_data_source, "note": "Run cicids_adapter.py or train_evaluate.py first"}


def _write_metadata(source: str, raw_path: Path, n_rows: int, threat_rate: float) -> None:
    global _last_data_source
    _last_data_source = source
    payload = {
        "data_source": source,
        "source_file": str(raw_path.name),
        "source_url": CICIDS_URL if source == "unb_download" else None,
        "mapped_rows": n_rows,
        "threat_rate": round(threat_rate, 4),
        "sample_rows": SAMPLE_ROWS,
        "random_seed": RANDOM_SEED,
        "manual_install_path": str(CICIDS_DIR / MANUAL_CICIDS_FILENAME),
    }
    METADATA_PATH.write_text(json.dumps(payload, indent=2))


def _load_manual_cicids() -> pd.DataFrame | None:
    """Use researcher-provided CICIDS2017 CSV if placed in datasets/cicids2017/."""
    manual = CICIDS_DIR / MANUAL_CICIDS_FILENAME
    if manual.exists():
        logger.info("Using manually installed CICIDS2017 file: %s", manual)
        df = pd.read_csv(manual, nrows=MAX_RAW_ROWS)
        return df.sample(n=min(SAMPLE_ROWS, len(df)), random_state=RANDOM_SEED)
    return None


def download_cicids_sample(force: bool = False) -> tuple[Path, str]:
    """
    Load CICIDS2017 sample from manual install, UNB download, or fallback.

    Returns (raw_csv_path, data_source) where data_source is one of:
    manual_install | unb_download | statistical_fallback | cached
    """
    global _last_data_source
    CICIDS_DIR.mkdir(parents=True, exist_ok=True)
    raw_path = CICIDS_DIR / "friday_ddos_sample.csv"

    if raw_path.exists() and not force:
        # Infer source from metadata if available
        if METADATA_PATH.exists():
            source = json.loads(METADATA_PATH.read_text()).get("data_source", "cached")
        else:
            source = "cached"
        _last_data_source = source
        logger.info("Using cached CICIDS2017 sample: %s (%s)", raw_path, source)
        return raw_path, source

    manual = _load_manual_cicids()
    if manual is not None:
        manual.to_csv(raw_path, index=False)
        _last_data_source = "manual_install"
        logger.info("Manual CICIDS2017 sample cached: %d rows", len(manual))
        return raw_path, "manual_install"

    try:
        logger.info("Downloading CICIDS2017 sample from UNB ISCX mirror...")
        with urlopen(CICIDS_URL, timeout=120) as response:
            content = response.read()
        df = pd.read_csv(BytesIO(content), nrows=MAX_RAW_ROWS)
        df = df.sample(n=min(SAMPLE_ROWS, len(df)), random_state=RANDOM_SEED)
        df.to_csv(raw_path, index=False)
        _last_data_source = "unb_download"
        logger.info("Downloaded and cached %d rows to %s", len(df), raw_path)
        return raw_path, "unb_download"
    except (URLError, TimeoutError, OSError, zipfile.BadZipFile) as exc:
        logger.warning("CICIDS2017 download failed (%s). Using statistical fallback.", exc)
        fallback = _generate_fallback_cicids_raw()
        fallback.to_csv(raw_path, index=False)
        _last_data_source = "statistical_fallback"
        logger.info("Fallback CICIDS2017-like sample saved: %s (%d rows)", raw_path, len(fallback))
        return raw_path, "statistical_fallback"


def _write_full_metadata(mapped: pd.DataFrame, files: dict) -> None:
    """Provenance for the full eight-file MachineLearningCSV evaluation."""
    global _last_data_source
    _last_data_source = "full_machinelearningcsv"
    per_day = mapped["source_day"].value_counts().to_dict() if "source_day" in mapped else {}
    per_cat = (
        mapped["attack_category"].value_counts().to_dict() if "attack_category" in mapped else {}
    )
    payload = {
        "data_source": "full_machinelearningcsv",
        "source_file": "8x official MachineLearningCSV (Monday..Friday)",
        "source_url": "https://www.unb.ca/cic/datasets/ids-2017.html",
        "files_loaded": {day: str(p.name) for day, p in files.items()},
        "mapped_rows": int(len(mapped)),
        "threat_rate": round(float(mapped[LABEL_COLUMN].mean()), 4),
        "records_per_source_day": {k: int(v) for k, v in per_day.items()},
        "records_per_attack_category": {k: int(v) for k, v in per_cat.items()},
        "random_seed": RANDOM_SEED,
        "manual_install_path": str(CICIDS_DIR),
    }
    METADATA_PATH.write_text(json.dumps(payload, indent=2))


def load_full_cicids_mapped(refresh: bool = False) -> pd.DataFrame:
    """
    Load and map ALL eight official CICIDS2017 MachineLearningCSV files.

    Preserves the original attack label (`source_label`), the canonical
    multiclass `attack_category`, and the `source_day` provenance tag.
    """
    if MAPPED_FULL_PATH.exists() and not refresh:
        logger.info("Using cached full mapped CICIDS2017: %s", MAPPED_FULL_PATH)
        return pd.read_csv(MAPPED_FULL_PATH)

    files = detect_full_dataset()
    if not files:
        raise FileNotFoundError("Full CICIDS2017 dataset not detected.")

    frames = []
    for day, path in files.items():
        logger.info("Loading + mapping %s (%s)...", path.name, day)
        raw = pd.read_csv(path, low_memory=False)
        mapped = map_cicids_to_pipeline_features(raw)
        mapped["source_day"] = day
        frames.append(mapped)
        del raw

    full = pd.concat(frames, ignore_index=True)
    full["attack_category"] = full["source_label"].map(canonical_attack_category)
    full.to_csv(MAPPED_FULL_PATH, index=False)
    _write_full_metadata(full, files)
    logger.info(
        "Mapped FULL CICIDS2017 (full_machinelearningcsv) -> %d rows, threat rate %.2f%%, %d attack categories",
        len(full),
        100 * full[LABEL_COLUMN].mean(),
        full["attack_category"].nunique(),
    )
    return full


def load_mapped_cicids(refresh: bool = False) -> pd.DataFrame:
    """
    Load mapped CICIDS2017 dataset.

    Automatically switches to the full eight-file evaluation when the genuine
    MachineLearningCSV files are present; otherwise falls back to the
    single-file (or statistical-fallback) path.
    """
    if detect_full_dataset():
        return load_full_cicids_mapped(refresh=refresh)

    if MAPPED_PATH.exists() and not refresh:
        return pd.read_csv(MAPPED_PATH)

    raw_path, source = download_cicids_sample(force=refresh)
    raw = pd.read_csv(raw_path)
    mapped = map_cicids_to_pipeline_features(raw)
    mapped.to_csv(MAPPED_PATH, index=False)
    _write_metadata(source, raw_path, len(mapped), float(mapped[LABEL_COLUMN].mean()))
    logger.info(
        "Mapped CICIDS2017 (%s) -> %d rows, threat rate %.2f%%",
        source,
        len(mapped),
        100 * mapped[LABEL_COLUMN].mean(),
    )
    return mapped


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    df = load_mapped_cicids(refresh=True)
    print(df[FEATURE_COLUMNS + [LABEL_COLUMN]].describe())
    print(f"Threat rate: {df[LABEL_COLUMN].mean():.2%}")
