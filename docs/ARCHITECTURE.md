# System architecture

## 1. Objective

Monitor authorized network traffic and classify network
flows using a trained machine learning model.

## 2. Monitoring layer

LAB-MONITOR runs Debian and the customized CICFlowMeter
extractor from vendor/cicflowmeter/.

The systemd service runs under a regular monitoring user
and exports completed network flows into CSV files.

The Linux service is independent of the Windows launcher.

## 3. Application layer

The Windows application contains three independent workers.

| Component | Responsibility |
|---|---|
| app/receiver.py | Receive complete CSV records over SFTP |
| app/inference.py | Prepare features and classify flows |
| app/dashboard.py | Display monitoring data and predictions |

The receiver verifies the SSH host key and authenticates
using a private key stored outside the repository.

## 4. Persistence layer

SQLite is used for local persistence.

| Table | Responsibility |
|---|---|
| flows | Received flow records and features |
| checkpoints | Per-source CSV byte offsets and headers |
| flow_predictions | Latest prediction for each flow |
| monitor_health | Monitoring service state |
| receiver_status | Last successful receiver poll |

A flow is identified by its source file path and byte
offset. Migrating historical CSVs to another directory
requires corresponding checkpoint migration.

## 5. Machine learning layer

The current deployment uses Random Forest Test16-v1.0.

The model supports 68 input features and nine classes:

- BENIGN
- DDoS
- DoS GoldenEye
- DoS Hulk
- DoS Slowhttptest
- DoS slowloris
- FTP-Patator
- PortScan
- SSH-Patator

The model metadata defines feature order, field mapping,
time conversion groups and extractor compatibility rules.

Replacement models must satisfy the supported artifact
format and feature contract.

The database stores the latest prediction for each flow.
A changed model profile can trigger reprocessing.

## 6. Supervision

main.py manages the three Windows application workers.

app/preflight.py checks startup prerequisites.

app/runtime.py provides rotating logs, worker supervision
and bounded restart attempts.

app/settings.py loads the centralized YAML configuration.

Ctrl+C stops the Windows workers without stopping the
Debian monitoring service.

## 7. Data flow

    Network traffic
          |
    CICFlowMeter
          |
       CSV files
          |
        SFTP
          |
       Receiver
          |
       SQLite
          |
    Model inference
          |
    Prediction storage
          |
       Dashboard

## 8. Deployment

Windows hosts the receiver, database, inference,
dashboard and application supervisor.

Debian hosts the independent monitoring service.

The current deployment uses SSH key authentication.
Installation tools are provided for both environments.

## 9. Validation

The repository restructuring preserved the existing model
artifact and prediction results on 177 historical flows.

The migrated deployment subsequently captured and processed
one new benign HTTP flow successfully, without duplicate
records or inference errors.

These tests verify operational integration. Broader accuracy,
generalization and feature-equivalence testing remain necessary.
