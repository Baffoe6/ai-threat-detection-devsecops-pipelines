"""
CICIDS2017 full-dataset inventory and label auditing.

Scans the eight official MachineLearningCSV files, records provenance
(size, rows, columns, SHA-256), the original attack-label distribution,
and the canonical binary/multiclass mapping used by external validation.

Outputs:
    results/cicids2017_dataset_inventory.csv
    results/cicids2017_label_mapping.csv

Paper relevance: Section IV-B (External Validation Protocol).
"""

from __future__ import annotations

import csv
import hashlib
import logging
from pathlib import Path

import pandas as pd

from config import DATASETS_DIR, RESULTS_DIR

logger = logging.getLogger(__name__)

CICIDS_DIR = DATASETS_DIR / "cicids2017"

# Official CICIDS2017 MachineLearningCSV filenames -> canonical source-day tag.
OFFICIAL_FILES: dict[str, str] = {
    "Monday-WorkingHours.pcap_ISCX.csv": "Monday",
    "Tuesday-WorkingHours.pcap_ISCX.csv": "Tuesday",
    "Wednesday-workingHours.pcap_ISCX.csv": "Wednesday",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv": "Thursday-WebAttacks",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv": "Thursday-Infiltration",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv": "Friday-Botnet",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv": "Friday-PortScan",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv": "Friday-DDoS",
}

# Minimum size (bytes) for a file to be considered a genuine full-day CSV
# (the statistical fallback sample is ~1.3 MB).
GENUINE_MIN_BYTES = 5 * 1024 * 1024


def find_label_column(columns: list[str]) -> str | None:
    for c in columns:
        if c.strip().lower() == "label":
            return c
    return None


def canonical_attack_category(raw_label: str) -> str:
    """Normalise a raw CICIDS2017 label into a canonical attack category."""
    s = str(raw_label).strip()
    u = s.upper()
    # Normalise mojibake / punctuation variants in Web Attack labels.
    if u == "BENIGN":
        return "BENIGN"
    if u == "DDOS":
        return "DDoS"
    if u.startswith("DOS"):
        return "DoS"
    if "PORTSCAN" in u:
        return "PortScan"
    if "PATATOR" in u:  # FTP-Patator, SSH-Patator
        return "BruteForce"
    if "WEB ATTACK" in u or "WEB-ATTACK" in u or "WEBATTACK" in u:
        return "WebAttack"
    if "INFIL" in u:  # Infiltration / Infilteration
        return "Infiltration"
    if u == "BOT" or "BOTNET" in u:
        return "Bot"
    if "HEARTBLEED" in u:
        return "Heartbleed"
    return "Other"


def detect_full_dataset() -> dict[str, Path]:
    """Return {source_day: path} for genuine official files present on disk."""
    present: dict[str, Path] = {}
    if not CICIDS_DIR.exists():
        return present
    for fname, day in OFFICIAL_FILES.items():
        p = CICIDS_DIR / fname
        if p.exists() and p.stat().st_size >= GENUINE_MIN_BYTES:
            present[day] = p
    return present


def _sha256(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def build_inventory(compute_hash: bool = True) -> tuple[list[dict], dict[str, int]]:
    """Scan present official files; return (per-file rows, aggregate label counts)."""
    present = detect_full_dataset()
    rows: list[dict] = []
    label_counts: dict[str, int] = {}

    for day, path in present.items():
        header = pd.read_csv(path, nrows=0)
        cols = list(header.columns)
        label_col = find_label_column(cols)
        if label_col is None:
            rows.append(
                {
                    "filename": path.name,
                    "source_day": day,
                    "path": str(path).replace("\\", "/"),
                    "file_size_bytes": path.stat().st_size,
                    "row_count": 0,
                    "column_count": len(cols),
                    "benign_count": 0,
                    "attack_count": 0,
                    "sha256": _sha256(path) if compute_hash else "",
                    "validation_status": "FAIL_NO_LABEL_COLUMN",
                }
            )
            continue

        labels = pd.read_csv(path, usecols=[label_col])[label_col].astype(str).str.strip()
        n = len(labels)
        benign = int((labels.str.upper() == "BENIGN").sum())
        attack = int(n - benign)
        for lab, cnt in labels.value_counts().items():
            label_counts[lab] = label_counts.get(lab, 0) + int(cnt)

        rows.append(
            {
                "filename": path.name,
                "source_day": day,
                "path": str(path).replace("\\", "/"),
                "file_size_bytes": path.stat().st_size,
                "row_count": n,
                "column_count": len(cols),
                "benign_count": benign,
                "attack_count": attack,
                "sha256": _sha256(path) if compute_hash else "",
                "validation_status": "PASS_GENUINE" if attack + benign == n and n > 0 else "WARNING",
            }
        )
        logger.info("Inventory %s: %d rows, %d benign, %d attack", path.name, n, benign, attack)

    return rows, label_counts


def write_inventory_csv(rows: list[dict], out_path: Path | None = None) -> Path:
    out_path = out_path or (RESULTS_DIR / "cicids2017_dataset_inventory.csv")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "filename",
        "source_day",
        "path",
        "file_size_bytes",
        "row_count",
        "column_count",
        "benign_count",
        "attack_count",
        "sha256",
        "validation_status",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)
    return out_path


def write_label_mapping_csv(label_counts: dict[str, int], out_path: Path | None = None) -> Path:
    out_path = out_path or (RESULTS_DIR / "cicids2017_label_mapping.csv")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(
            ["original_label", "record_count", "attack_category", "binary_label", "action", "reason"]
        )
        for lab, cnt in sorted(label_counts.items(), key=lambda kv: -kv[1]):
            cat = canonical_attack_category(lab)
            binary = 0 if cat == "BENIGN" else 1
            action = "retain"
            reason = "BENIGN->0" if binary == 0 else f"non-benign->1 (category {cat})"
            if cat == "Other":
                action = "retain_as_threat_flagged"
                reason = "Unrecognised non-benign label; retained as threat, NOT auto-benign"
            w.writerow([lab, cnt, cat, binary, action, reason])
    return out_path


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
    inv_rows, labels = build_inventory(compute_hash=True)
    inv = write_inventory_csv(inv_rows)
    lab = write_label_mapping_csv(labels)
    total = sum(r["row_count"] for r in inv_rows)
    print(f"Files: {len(inv_rows)} | total rows: {total}")
    print("Label distribution:")
    for k, v in sorted(labels.items(), key=lambda kv: -kv[1]):
        print(f"  {k!r}: {v}  -> {canonical_attack_category(k)}")
    print(f"Wrote {inv}")
    print(f"Wrote {lab}")
