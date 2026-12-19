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


def convert(pcap, output, packet_filter, java_home, project):
    output.mkdir()
    filtered = output / pcap.name
    subprocess.run(
        ["/usr/bin/tcpdump", "-r", str(pcap), "-w", str(filtered), packet_filter],
        timeout=30, check=True,
    )
    if filtered.stat().st_size <= 24:
        return None
    subprocess.run(
        [str(java_home / "bin/java"),
         "-Djava.library.path=jnetpcap/linux/jnetpcap-1.4.r1425",
         "-cp", "build/install/CICFlowMeter/lib/*", "cic.cs.unb.ca.ifm.Cmd",
         str(filtered), f"{output}/"],
        cwd=project, timeout=90, check=True,
    )
    generated = output / f"{pcap.name}_Flow.csv"
    return generated if generated.exists() else None


def publish(pcap, timestamp, java_home, project, live):
    target = live / f"live-java-{timestamp}_Flow.csv"
    if target.exists():
        return
    with tempfile.TemporaryDirectory(prefix=".java-flow-", dir=live) as temp:
        output = Path(temp)
        merged = output / "merged.csv"
        header = None
        row_count = 0
        # Isolate IPv4 ICMP before correcting the Java converter's protocol field.
        filters = (("other", "(ip or ip6) and not icmp"), ("icmp", "icmp"))
        with merged.open("w", newline="", encoding="utf-8") as destination:
            writer = csv.writer(destination)
            for name, packet_filter in filters:
                generated = convert(pcap, output / name, packet_filter, java_home, project)
                if generated is None:
                    continue
                with generated.open(newline="", encoding="utf-8-sig") as file:
                    reader = csv.reader(file)
                    columns = next(reader, [])
                    if not {"Src IP", "Dst IP", "Dst Port", "Protocol"}.issubset(columns):
                        raise ValueError(f"Unexpected Java flow header for {pcap.name}")
                    if header is None:
                        header = columns
                        writer.writerow(header)
                    elif columns != header:
                        raise ValueError(f"Inconsistent Java flow headers for {pcap.name}")
                    protocol_index = columns.index("Protocol")
                    for row in reader:
                        if name == "icmp":
                            row[protocol_index] = "1"
                            if "Flow ID" in columns:
                                flow_id = columns.index("Flow ID")
                                row[flow_id] = row[flow_id].rsplit("-", 1)[0] + "-1"
                        writer.writerow(row)
                        row_count += 1
        if row_count:
            merged.replace(target)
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
