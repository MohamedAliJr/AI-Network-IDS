# AI Network IDS - Installation

## 1. Windows prerequisites

- Windows 11
- Python 3.13
- Git
- VirtualBox
- OpenSSH client
- Access to an authorized monitoring laboratory

VS Code is recommended but is not required at runtime.

## 2. Obtain the repository

Clone the shared AI-Network-IDS repository once it has
been published, or obtain an authorized local copy.

Open PowerShell in the repository root.

## 3. Install the Windows application

Run:

    .\setup.ps1

The script creates a local virtual environment if needed,
installs dependencies and verifies application imports.

An existing compatible environment can be reused.

## 4. Configure the application

Edit:

    config/settings.yaml

Verify the monitoring VM address, SSH port, username,
SSH key path, remote directory and service name.

Use your own SSH key. Never distribute another user's
private key or commit private keys to Git.

The remote SSH host key must be independently verified
and trusted before connecting.

## 5. Verify the system

Start the configured LAB-MONITOR VM.

Double-click:

    check.bat

Alternatively, run:

    .\.venv\Scripts\python.exe main.py --check-only

## 6. Launch the application

Double-click:

    start.bat

Alternatively, run:

    .\.venv\Scripts\python.exe main.py

Default dashboard:

    http://127.0.0.1:8501

Press Ctrl+C to stop the application.

Do not run the old scheduled receiver simultaneously.

## 7. Runtime storage

The application creates its local database and log files.

    data/
    logs/

These directories must not be committed to Git.

## 8. Model replacement

Stop the application before replacing:

    models/model.joblib
    models/metadata.json

Use only trusted, compatible model artifacts.

## 9. Debian monitoring deployment

Obtain the following repository components on Debian:

    vendor/
    deployment/
    requirements-monitor.txt

Place them under ~/AI-Network-IDS.

Use Debian with Python 3.13.

As the regular monitoring user, run:

    bash deployment/setup_monitor.sh enp0s8

Replace enp0s8 with the authorized monitoring interface.

The installer creates the monitoring environment and
generates a systemd service configuration.

For a fresh installation only, an authorized administrator
must review and install the generated service.

If sudo is unavailable, use the existing root account
through su or the local VM console.

Do not overwrite an existing monitoring service without
backing up its configuration and historical flow files.

Configure monitor.remote_dir in Windows settings.yaml
to point to the new Linux project's live directory.

Run check.bat to verify the system.

Only monitor authorized networks.

## 10. Deployment portability

The portable systemd template is:

    deployment/ai-flow-monitor.service.in

The generated service configuration must be reviewed
before installation by an authorized administrator.

For a fresh installation, install the generated unit
in /etc/systemd/system/ as ai-flow-monitor.service,
reload systemd and enable the service.

Use your actual Linux username, installation directory,
network interface and SSH connection settings.

The tracked config/settings.yaml contains the reference
laboratory settings. Edit it locally for your environment
and review changes before committing.

The application does not currently load a separate
settings.local.yaml override.

## 11. Existing installations

Do not copy historical CSV files into a different remote
directory without migrating receiver checkpoints.

Back up the database and service configuration before
changing an existing deployment.

Never share private SSH keys, captured traffic or
personal runtime data through Git.
