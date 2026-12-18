"""Convert finalized rolling PCAPs into Java CICFlowMeter CSVs."""
import argparse
import csv
from datetime import datetime
from pathlib import Path
import re
import subprocess
import tempfile
import time

CAPTURE = re.compile(r"traffic-(\d{8}-\d{6})\.pcap")


def publish(pcap, timestamp, java_home, project, live):
    target = live / f"live-java-{timestamp}_Flow.csv"
    if target.exists():
        return
    with tempfile.TemporaryDirectory(prefix=".java-flow-", dir=live) as temp:
        output = Path(temp)
        filtered = output / pcap.name
        # ARP is an Ethernet protocol and has no IP flow fields.
        subprocess.run(
            ["/usr/bin/tcpdump", "-r", str(pcap), "-w", str(filtered), "(ip or ip6) and not arp"],
            timeout=30, check=True,
        )
        if filtered.stat().st_size <= 24:
            return
        subprocess.run(
            [str(java_home / "bin/java"),
             "-Djava.library.path=jnetpcap/linux/jnetpcap-1.4.r1425",
             "-cp", "build/install/CICFlowMeter/lib/*", "cic.cs.unb.ca.ifm.Cmd",
             str(filtered), f"{output}/"],
            cwd=project, timeout=90, check=True,
        )
        generated = output / f"{pcap.name}_Flow.csv"
        if generated.exists():
            with generated.open(newline="", encoding="utf-8-sig") as file:
                reader = csv.reader(file)
                header = next(reader, [])
                if not {"Src IP", "Dst IP", "Dst Port", "Protocol"}.issubset(header):
                    raise ValueError(f"Unexpected Java flow header for {pcap.name}")
                if next(reader, None) is None:
                    return
            generated.replace(target)
            print(f"Published {target.name}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    for name in ("captures", "java-home", "project", "live", "state"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--since", required=True)
    args = parser.parse_args()
    datetime.strptime(args.since, "%Y%m%d-%H%M%S")
    args.state.mkdir(parents=True, exist_ok=True)
    retry_at = {}
    while True:
        for pcap in sorted(args.captures.glob("traffic-*.pcap")):
            match = CAPTURE.fullmatch(pcap.name)
            if not match or match[1] < args.since:
                continue
            done = args.state / pcap.name
            if done.exists() or time.monotonic() < retry_at.get(pcap.name, 0):
                continue
            try:
                publish(pcap, match[1], args.java_home, args.project, args.live)
                done.touch()
                retry_at.pop(pcap.name, None)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                print(f"Retrying {pcap.name}: {exc}", flush=True)
                retry_at[pcap.name] = time.monotonic() + 60
        time.sleep(2)


if __name__ == "__main__":
    main()
