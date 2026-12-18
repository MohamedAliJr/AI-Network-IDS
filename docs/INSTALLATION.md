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

    models/autoencoder/model.npz
    models/autoencoder/metadata.json
    models/random_forest/model.joblib
    models/random_forest/metadata.json

Use only trusted, compatible model artifacts.

## 9. Java live flow export on Debian

Install tcpdump, Python 3, and systemd on the monitor. Provide the lab-validated
CICFlowMeter 4.0 build and a compatible JDK separately. The exporter expects
the Gradle install distribution under `build/install/CICFlowMeter/lib` and
the Linux jNetPcap native library under `jnetpcap/linux/jnetpcap-1.4.r1425`.
Use the build that produces the flow headers expected by the IDS models.

From the repository on the monitor, run as the regular monitor account:

```bash
bash deployment/setup_monitor.sh enp0s8 /path/to/jdk /path/to/CICFlowMeter
```

Replace the interface and paths with the authorized lab settings. Setup checks
the dependencies and generates two units in `deployment/generated/`.
It records a cutover time so earlier captures are skipped.

Review the generated units. From the repository root, install them as
administrator and start the exporter:

```bash
install -m 0644 deployment/generated/ai-lab-capture.service /etc/systemd/system/
install -m 0644 deployment/generated/ai-flow-monitor.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ai-flow-monitor.service
systemctl is-active ai-lab-capture.service ai-flow-monitor.service
```

The exporter starts the capture service as a dependency. The capture service
publishes finalized IP-only PCAPs roughly every 30 seconds. The Java exporter
converts them and publishes complete CSVs in `live/`. Set
`monitor.remote_dir` in Windows settings to that directory and run
`check.bat`. Keep captures, access keys, and runtime databases out of Git.

### Updating an existing monitor

Back up its service files and runtime data. If it uses an earlier
`java-export.conf` systemd override, archive that override before installing
the new units so it cannot replace the new exporter command. After installing
the units, run `systemctl restart ai-lab-capture.service ai-flow-monitor.service`.
Check both service statuses and send one normal HTTP request to confirm the
new CSV reaches the IDS.
