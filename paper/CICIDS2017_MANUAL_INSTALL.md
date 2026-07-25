# CICIDS2017 Manual Installation (Windows)

For camera-ready / genuine external validation, the pipeline must load the official CICIDS2017 Machine Learning CSV—not the statistical fallback.

## Why auto-download may fail

As of 2026-07-25 on this host:

 DNS for `iscxdownloads.cs.unb.ca` returns NXDOMAIN (legacy UNB mirror host is gone).
 The project URL in `cicids_adapter.py` therefore cannot resolve.
 Official acquisition is via the CIC landing page: [https://www.unb.ca/cic/datasets/ids-2017.html](https://www.unb.ca/cic/datasets/ids-2017.html) (“Download this dataset” → `MachineLearningCSV.zip`).

Do not rename unrelated CSVs or treat `friday_ddos_sample.csv` (8,000-row fallback) as genuine.

## Expected install path (required by adapter)

```
prototype/datasets/cicids2017/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

Filename must match exactly (capitalisation as above). Typical genuine size is on the order of ~70–80 MB (orders of magnitude larger than the ~1.3 MB fallback sample).

## Option A — PowerShell install after you obtain `MachineLearningCSV.zip`

1. Download `MachineLearningCSV.zip` from the CIC/UNB dataset page (registration/portal as required by CIC).
2. Place the zip somewhere accessible, e.g. `Downloads\MachineLearningCSV.zip`.
3. Run:

```powershell
$Root = "C:\Users\BAFFO\Downloads\PUBLICATIONS\AI-Driven Threat Detection in Cloud-Native DevSecOps Pipelines"
$Zip  = "$env:USERPROFILE\Downloads\MachineLearningCSV.zip"   # adjust if needed
$Dest = Join-Path $Root "prototype\datasets\cicids2017"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null

# Extract (zip layout may nest a folder — search recursively for the Friday DDoS CSV)
Expand-Archive -Path $Zip -DestinationPath (Join-Path $Dest "_extract") -Force
$Csv = Get-ChildItem (Join-Path $Dest "_extract") -Recurse -Filter "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv" |
  Select-Object -First 1
if (-not $Csv) { throw "Friday DDoS CSV not found inside zip" }
if ($Csv.Length -lt 50MB) { throw "File too small to be genuine CICIDS Friday DDoS CSV ($($Csv.Length) bytes)" }

Copy-Item $Csv.FullName (Join-Path $Dest $Csv.Name) -Force

# Remove cached fallback so the adapter cannot reuse synthetic rows
Remove-Item (Join-Path $Dest "friday_ddos_sample.csv") -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $Root "prototype\datasets\cicids2017_mapped.csv") -Force -ErrorAction SilentlyContinue

# Verify Label column exists
python -c "import pandas as pd; p=r'$Dest\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv'; df=pd.read_csv(p, nrows=5); print(df.columns.tolist()); assert any(c.strip()=='Label' for c in df.columns)"

# Re-run full pipeline
Set-Location (Join-Path $Root "prototype")
python train_evaluate.py > ..\results\cicids2017_real_validation_log.txt

# Assert genuine source
python -c "import json; from pathlib import Path; m=json.loads(Path(r'$Root\results\publication_metrics.json').read_text()); s=m['external_validation_cicids2017']['data_source']; print('data_source=',s); assert s in ('manual_install','unb_download'), s"
```

4. Confirm in `results/publication_metrics.json`:

```json
"data_source": "manual_install"
```

## Option B — Place a single CSV manually

1. Obtain `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` from the official CIC `MachineLearningCSV` distribution.
2. Copy to `prototype/datasets/cicids2017/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`.
3. Delete `prototype/datasets/cicids2017/friday_ddos_sample.csv` if present.
4. Run `python prototype/train_evaluate.py` and assert `data_source` ≠ `statistical_fallback`.

## Authenticity checks (minimum)

| Check | Expectation |
|-------|-------------|
| Filename | Exact Friday DDoS ISCX CSV name |
| Size | ≫ 50 MB (fallback is ~1.3 MB) |
| Rows (full file) | Tens to hundreds of thousands (adapter then samples 8,000) |
| Label column | `Label` or ` Label` with BENIGN + attack classes (e.g. DDoS) |
| Metadata | `data_source` = `manual_install` or `unb_download` |

## Fallback activation condition (do not ignore)

In `download_cicids_sample()`:

1. If `force=False` and `friday_ddos_sample.csv` exists → cached (may still be old fallback).
2. Else if manual Friday CSV exists → `manual_install`.
3. Else try UNB URL download → `unb_download`.
4. Else on network/DNS failure → `statistical_fallback`.

Do not submit with `"data_source": "statistical_fallback"` unless clearly labeled as a limitation.

## Provenance

See `prototype/datasets/cicids2017_metadata.json`, `results/cicids2017_dataset_inventory.csv`, and `paper/CICIDS2017_FEATURE_MAPPING.md`.
