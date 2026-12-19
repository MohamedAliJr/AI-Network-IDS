# AI Network IDS

The monitor publishes network flow CSVs over SFTP. The Windows IDS receives them,
stores them in SQLite, and serves a local dashboard.

## Start here

Use the [bootstrap installation](#build-a-new-virtualbox-lab) for a new lab.
Use [manual setup](#manual-setup) if you already have a monitor or need to
configure one yourself.

## Installation

### Build a new VirtualBox lab

This route starts with a fresh clone and creates a lightweight Alpine Linux 3.24.4
client with 512 MiB RAM and one virtual CPU, plus a Debian server and monitor
with 1 GiB RAM and one virtual CPU each. The Alpine client sends the HTTP
smoke-test request and the Debian monitor runs Java CICFlowMeter.

Use the built-in Windows PowerShell on Windows 11. Install VirtualBox 7.2,
Python 3.13, and Git if they are missing. The bootstrap checks for Windows
OpenSSH Client and explains how to enable it if needed. The host needs space
for three virtual disks and the Debian and Alpine images. The Windows host
downloads the pinned Alpine image automatically, verifies its SHA-512, and
caches it under `data/bootstrap-assets/`. The Debian guests need internet
access for their packages.

1. In Windows PowerShell, clone the project and enter the repository:

   ```powershell
   git clone https://github.com/MohamedAliJr/AI-Network-IDS.git
   cd AI-Network-IDS
   ```

2. Download `debian-13-genericcloud-amd64.tar.xz` and `SHA512SUMS` from the
   same Debian 13 cloud image directory. The archive supplies the disk for
   both Debian VMs. [Official Debian cloud images](https://cloud.debian.org/images/cloud/trixie/latest/)

   In the download folder, run the following commands. The checksum must match
   before the archive is extracted as `disk.raw`.

   ```powershell
   $archive = 'debian-13-genericcloud-amd64.tar.xz'
   $entry = Select-String -Path .\SHA512SUMS -Pattern ('\s+\*?' + [regex]::Escape($archive) + '$')
   if (-not $entry -or (Get-FileHash $archive -Algorithm SHA512).Hash -ne ($entry.Line -split '\s+')[0]) {
       throw 'Debian image checksum mismatch'
   }
   tar.exe -xf $archive
   ```
3. [Download the Java runtime bundle](https://github.com/MohamedAliJr/AI-Network-IDS/releases/download/cicflowmeter-runtime-4.0-98a5ebad/cicflowmeter-lab-runtime.tar.gz)
   from GitHub Releases. Leave the archive compressed. It includes the tested
   JDK, CICFlowMeter libraries, and jNetPcap. The bootstrap verifies its SHA-256
   against [the runtime manifest](deployment/java-runtime.json).
4. Return to the repository root in Windows PowerShell. Replace the two example
   paths with the paths to your downloads, then run:

   ```powershell
   ./deployment/bootstrap_lab.ps1 -DebianRawImage "C:/path/to/disk.raw" `
     -JavaRuntimeBundle "C:/path/to/cicflowmeter-lab-runtime.tar.gz"
   ```

The bootstrap creates three named VMs with NAT and an isolated internal
network, generates new SSH keys, installs nginx and the monitor services,
installs the Windows dependencies, and runs a benign HTTP test. It uses an
isolated settings file and database under `data/bootstrap/<name>/`. It checks
SFTP and the expected `BENIGN` prediction before printing the commands to
start this lab's dashboard. Run both printed commands in the same PowerShell
terminal. The first selects the generated settings, and the second launches
the IDS. Use the dashboard URL printed by the script, which defaults to
[port 8511](http://127.0.0.1:8511/). You can stop here once the smoke test passes
and the dashboard opens.

The defaults are VM prefix `IDS-LAB`, Windows SSH ports `2324–2326`, and
dashboard port `8511`. Use `-Name`, `-FirstSshPort`, and `-DashboardPort`
when another lab uses those names or ports. An existing lab directory is
preserved. If setup stops partway through, consult the named VM consoles and
the SSH diagnostics under its lab directory before attempting a new lab.
Generated keys and runtime data are local and should not be shared.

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
