# AI Network IDS

AI-based network intrusion detection system using
network flow analysis and machine learning.

## Overview

The system monitors authorized laboratory network traffic,
extracts flow features, transfers CSV records through SFTP,
stores them in SQLite and performs machine learning inference.

A Streamlit dashboard displays network flows, predictions
and monitoring health.

## Current model

| Property | Value |
|---|---|
| Algorithm | Random Forest |
| Version | Test16-v1.0 |
| Features | 68 |
| Classes | 9 |
| Normal class | BENIGN |

The model is stored in models/model.joblib, with its feature
contract and compatibility rules in models/metadata.json.

## Architecture

    Debian monitoring VM
            |
    Customized CICFlowMeter
            |
        SSH / SFTP
            |
      Windows receiver
            |
          SQLite
            |
      ML inference engine
            |
      Streamlit dashboard

## Quick start

On Windows with Python 3.13:

    .\setup.ps1

Configure config/settings.yaml for your laboratory.

Start LAB-MONITOR and run:

    .\check.bat
    .\start.bat

Alternatively, use the project virtual environment:

    .\.venv\Scripts\python.exe main.py --check-only
    .\.venv\Scripts\python.exe main.py

Dashboard: http://127.0.0.1:8501

Press Ctrl+C to stop the Windows application.

## Repository structure

| Directory | Purpose |
|---|---|
| app/ | Application components |
| config/ | Central configuration |
| models/ | Trained model and metadata |
| vendor/ | Customized CICFlowMeter |
| deployment/ | Debian installation tools |
| maintenance/ | Optional maintenance utilities |
| docs/ | Project documentation |

## Main capabilities

- Automated flow reception through authenticated SSH/SFTP
- Persistent SQLite storage and file-offset checkpoints
- Metadata-driven model inference
- Interactive monitoring dashboard
- Single-command application startup
- Automated preflight verification
- Rotating logs and bounded worker recovery
- Windows and Debian installation tools

## Documentation

- [Installation guide](docs/INSTALLATION.md)
- [System architecture](docs/ARCHITECTURE.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

## Security and limitations

Only monitor networks for which you have authorization.

Private keys, captured traffic, databases, logs and
virtual environments must remain outside version control.

Load only trusted model artifacts. Joblib deserialization
is not safe for untrusted files.

Live predictions are provisional. Model compatibility checks
and operational tests do not establish detection accuracy.

Changing the remote directory of existing CSV files requires
checkpoint migration to prevent historical reimports.

This project is an academic prototype, not a production
security appliance.

## Licensing

Third-party licensing is documented separately.
Distribution terms for the project's original code and
trained model must be agreed by their respective owners.

## Training dataset and attribution

The deployed model was trained using CIC-IDS2017.

See [Third-party notices](THIRD_PARTY_NOTICES.md)
for the dataset citation and software licensing information.
