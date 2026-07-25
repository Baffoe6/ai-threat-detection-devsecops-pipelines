# System Architecture Diagrams

## 1. High-Level DevSecOps Threat Detection Architecture

```mermaid
flowchart TB
    subgraph Sources["Telemetry Sources"]
        CI["CI/CD Pipeline\n(GitHub Actions, Jenkins)"]
        CS["Container Scanner\n(Trivy, Snyk)"]
        K8S["Kubernetes Audit Logs\n(Falco, API Server)"]
        SEC["Secrets Scanner\n(GitLeaks, Vault)"]
    end

    subgraph Ingestion["Data Ingestion Layer"]
        COL["Log Collector / Fluent Bit"]
        NORM["Feature Normalizer"]
    end

    subgraph ML["AI Detection Engine"]
        ISO["Isolation Forest\n(Unsupervised)"]
        RF["Random Forest\n(Supervised)"]
        XGB["XGBoost\n(Supervised)"]
        SCORE["Risk Scoring & Fusion"]
    end

    subgraph Response["DevSecOps Response"]
        ALERT["Alert Manager\n(PagerDuty, Slack)"]
        BLOCK["Pipeline Gate\n(Fail Build)"]
        SOAR["SOAR / Ticketing\n(Jira, ServiceNow)"]
    end

    CI --> COL
    CS --> COL
    K8S --> COL
    SEC --> COL
    COL --> NORM
    NORM --> ISO
    NORM --> RF
    NORM --> XGB
    ISO --> SCORE
    RF --> SCORE
    XGB --> SCORE
    SCORE --> ALERT
    SCORE --> BLOCK
    SCORE --> SOAR
```

## 2. ML Pipeline Workflow

```mermaid
flowchart LR
    A["Simulated / Real\nTelemetry"] --> B["Feature\nExtraction"]
    B --> C["StandardScaler\nNormalization"]
    C --> D{"Train / Test\nSplit 80/20"}
    D --> E["Model Training"]
    E --> F["Evaluation\nAcc, Prec, Rec, F1, FPR"]
    F --> G["Model Persistence\n(.joblib)"]
    G --> H["Flask API\nInference"]
    F --> I["Results JSON\n(Paper Tables)"]
```

## 3. Threat Detection Sequence

```mermaid
sequenceDiagram
    participant Dev as Developer
    participant CI as CI/CD Pipeline
    participant ML as AI Detector
    participant SOC as Security Team

    Dev->>CI: Push code / trigger build
    CI->>CI: Run build, scan, deploy stages
    CI->>ML: Send telemetry features
    ML->>ML: Score with XGBoost / Isolation Forest
    alt Threat Detected
        ML->>CI: Block pipeline (gate)
        ML->>SOC: Alert with MITRE technique tag
        SOC->>CI: Investigate & remediate
    else Benign
        ML->>CI: Allow pipeline to proceed
    end
```

## 4. MITRE ATT&CK Mapping (Simulated Threats)

| MITRE ID | Technique | Simulated Feature Signal |
|----------|-----------|--------------------------|
| T1059 | Command and Scripting Interpreter | High `failed_steps`, long `build_duration_sec` |
| T1610 | Deploy Container | Elevated `container_scan_critical` |
| T1552 | Unsecured Credentials | High `secrets_exposure_score` |
| T1078 | Valid Accounts | High `off_hours_activity`, `api_calls_per_min` |
| T1048 | Exfiltration | High `network_egress_mb` |

## 5. Deployment Target (Future Phase)

```mermaid
flowchart TB
    subgraph K8S["Kubernetes Cluster"]
        POD["Detector Pod\n(Flask + Models)"]
        CM["ConfigMap\n(hyperparameters)"]
        SEC["Secret\n(API keys)"]
        SVC["Service\nClusterIP :5000"]
        ING["Ingress\nHTTPS"]
    end

    POD --> CM
    POD --> SEC
    SVC --> POD
    ING --> SVC
```
