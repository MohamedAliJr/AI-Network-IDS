# AI Network IDS

The monitor publishes network flow CSVs over SFTP. The Windows IDS receives them,
stores them in SQLite, and serves a local dashboard.

## Start here

Use the [bootstrap installation](#build-a-new-virtualbox-lab) for a new lab.
Use [manual setup](#manual-setup) if you already have a monitor or need to
configure one yourself.

## Installation

### Build a new VirtualBox lab

On Windows 11, install VirtualBox 7.2, Python 3.13, and Git. Use Windows
PowerShell and keep internet access available during setup.

1. Clone the repository:

   ```powershell
   git clone https://github.com/MohamedAliJr/AI-Network-IDS.git
   cd AI-Network-IDS
   ```

2. Download `debian-13-genericcloud-amd64.tar.xz` and `SHA512SUMS`. Compare
   the output of `Get-FileHash debian-13-genericcloud-amd64.tar.xz -Algorithm SHA512`
   with the matching entry in `SHA512SUMS`, then run
   `tar.exe -xf debian-13-genericcloud-amd64.tar.xz` to extract `disk.raw`.
   [Debian downloads](https://cloud.debian.org/images/cloud/trixie/latest/)
3. Download the [Java runtime bundle](https://github.com/MohamedAliJr/AI-Network-IDS/releases/download/cicflowmeter-runtime-4.0-98a5ebad/cicflowmeter-lab-runtime.tar.gz)
   and leave it compressed.
4. From the repository folder, run the bootstrap with your actual file paths:

   ```powershell
   .\deployment\bootstrap_lab.ps1 -DebianRawImage "C:/path/to/disk.raw" `
     -JavaRuntimeBundle "C:/path/to/cicflowmeter-lab-runtime.tar.gz"
   ```

5. After the smoke test passes, run both commands printed by the bootstrap in
   the same PowerShell window. Open the dashboard URL it prints.

## Manual setup

### Connect to an existing monitor

Use this path if you already have a configured Debian monitor and SFTP access.

#### Windows prerequisites

- Windows 11
- Python 3.13
- Git
- VirtualBox
- Access to an authorized monitoring laboratory

VS Code is recommended but is not required at runtime.

#### Obtain the repository

Clone the [AI-Network-IDS repository](https://github.com/MohamedAliJr/AI-Network-IDS)
or obtain an authorized local copy.

Open PowerShell in the repository root.

#### Install the Windows application

Run:

    .\setup.ps1

The script creates a local virtual environment if needed,
installs dependencies and verifies application imports.

An existing compatible environment can be reused.

#### Configure the application

Edit:

    config/settings.yaml

Verify the monitoring VM address, SSH port, username,
SSH key path, remote directory and service name.

If Windows cannot find `ssh.exe` or `scp.exe`, enable OpenSSH Client in
Windows Optional features. Use your own SSH key. Never distribute another user's
private key or commit private keys to Git.

The remote SSH host key must be independently verified
and trusted before connecting.

#### Verify the system

Start the configured LAB-MONITOR VM.

Double-click:

    check.bat

Alternatively, run:

    .\.venv\Scripts\python.exe main.py --check-only

#### Launch the application

In VS Code, open the `AI-Network-IDS` folder. In the Command Palette, choose
**Tasks: Run Task**, then **Start IDS**. The task runs in the integrated
terminal and exits on Ctrl+C without the Windows batch prompt.

You can also double-click `start.bat`. If interrupted with Ctrl+C, the batch
launcher may ask whether to terminate the batch job.

Alternatively, run:

    .\.venv\Scripts\python.exe main.py

Default dashboard:

    http://127.0.0.1:8501

Press Ctrl+C to stop the application.

Do not run the old scheduled receiver simultaneously.

### Java live flow export on Debian

Install tcpdump, libpcap-dev, Python 3, and systemd on the monitor. Provide the lab-validated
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
converts IPv4 ICMP separately so it can assign protocol 1 to ping flows before
merging the results into the published CSV. ICMP flows have no TCP or UDP ports,
so the exported port fields can be 0. Complete CSVs are published in `live/`. Set
`monitor.remote_dir` in Windows settings to that directory and run
`check.bat`. Keep captures, access keys, and runtime databases out of Git.

#### Updating an existing monitor

Back up its service files and runtime data. If it uses an earlier
`java-export.conf` systemd override, archive that override before installing
the new units so it cannot replace the new exporter command. After installing
the units, run `systemctl restart ai-lab-capture.service ai-flow-monitor.service`.
Check both service statuses and send one normal HTTP request to confirm the
new CSV reaches the IDS.

## Maintenance

### Runtime storage

The application creates its local database and log files.

    data/
    logs/

These directories must not be committed to Git.

### Clear saved flows

Stop the IDS before clearing the database, then run
`.venv\Scripts\python.exe -m app.reset_flows clear` from the project folder.
This deletes stored flows and predictions and resets the next flow ID to 1.
Receiver checkpoints are preserved so older captures are not imported again.

### Model replacement

Stop the application before replacing:

    models/autoencoder/model.npz
    models/autoencoder/metadata.json
    models/random_forest/model.joblib
    models/random_forest/metadata.json

Use only trusted, compatible model artifacts.

## Live traffic

The dashboard defaults to **All traffic**, which shows all stored flows,
including any test flows imported into the active database. **Live traffic**
defaults to the last hour and uses the monitor's capture filenames and the
lab's local clock.

LAB-MONITOR runs the Java exporter automatically. The packet capture service
finalizes rolling PCAP files, and the exporter converts them with Java
CICFlowMeter and publishes complete `live-java-YYYYMMDD-HHMMSS_Flow.csv` files
for the Windows receiver. Saved captures from before the cutover are skipped.

For another monitor, see the [Java exporter setup](#java-live-flow-export-on-debian).

## Models

- `models/autoencoder/model.npz` flags compatible flows as benign or malicious.
- `models/random_forest/model.joblib` names flagged attacks. It can return
  `UNKNOWN_ATTACK` or the shared `SYN flood / UDP-Lag` label. The dashboard
  and its prediction CSV display the shared label as `SYN flood`. SQLite
  retains the original verdict.

The model pair requires Java CICFlowMeter features. Only load trusted
artifacts. See the [third-party notices](THIRD_PARTY_NOTICES.md) for attribution.

## Architecture

The monitor exports flow CSVs. The Windows receiver imports production capture
files over authenticated SFTP and tracks each file's read offset in SQLite.
The inference worker loads the autoencoder and Random Forest from the model
directories configured in settings.yaml. Model metadata defines feature order,
file checksums and the thresholds used for verdicts.

The autoencoder classifies compatible Java CICFlowMeter flows. The Random
Forest names flagged attacks and returns UNKNOWN_ATTACK when the winning vote
or margin is too low. The Java exporter supplies the feature schema for both
models.

The Streamlit dashboard reads the database. The traffic source selection
applies to Overview, Traffic Analysis, and AI Detection. The AI Detection tab
contains network and prediction filters, a flow details inspector, and a CSV
export. The filters in that tab apply to the prediction table and its export.
Receiver and monitor health show the state of those services independently of
the selected traffic scope.
