# AI Network IDS

The monitor publishes network flow CSVs over SFTP. The Windows IDS receives them,
stores them in SQLite, and serves a local dashboard.

## Start the IDS

1. Configure the monitor host, SSH key and remote flow directory in
   [settings.yaml](config/settings.yaml). The SSH host key must already be trusted.
2. Run [setup.ps1](setup.ps1) with Python 3.13 installed.
3. Run [check.bat](check.bat) for preflight, then [start.bat](start.bat).
4. Open the [IDS dashboard](http://127.0.0.1:8501).

See [installation](docs/INSTALLATION.md) for monitor setup. Database and log
files are created at runtime.

## Live traffic

The dashboard defaults to **All traffic**, which shows all stored production
flows. **Live traffic** defaults to the last hour and uses the monitor's capture
filenames and the lab's local clock. Historical test CSVs are outside the receiver's
production naming convention.

LAB-MONITOR runs the Java exporter automatically. The packet capture service
finalizes rolling PCAP files, and the exporter converts them with Java
CICFlowMeter and publishes complete `live-java-YYYYMMDD-HHMMSS_Flow.csv` files
for the Windows receiver. Saved captures from before the cutover are skipped.

For another monitor, see the [Java exporter setup](docs/INSTALLATION.md#java-live-flow-export).

## Models

- `models/autoencoder/model.npz` flags compatible flows as benign or malicious.
- `models/random_forest/model.joblib` names flagged attacks. It can return
  `UNKNOWN_ATTACK` or the shared `SYN flood / UDP-Lag` label.

The model pair requires Java CICFlowMeter features. Only load trusted
artifacts. See the [third-party notices](THIRD_PARTY_NOTICES.md) for attribution.
