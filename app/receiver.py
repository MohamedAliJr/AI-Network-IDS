
import argparse
import csv
import json
import sqlite3
import time
from pathlib import Path, PurePosixPath

import paramiko

from app.capture_files import capture_time
from app.settings import SETTINGS, project_path
from shlex import quote

BASE = Path(__file__).resolve().parent.parent
DB_PATH = project_path(SETTINGS["database"]["path"])

SSH_HOST = SETTINGS["monitor"]["ssh_host"]
SSH_PORT = SETTINGS["monitor"]["ssh_port"]
SSH_USER = SETTINGS["monitor"]["ssh_user"]
SSH_KEY = project_path(SETTINGS["monitor"]["ssh_key"])

REMOTE_DIR = SETTINGS["monitor"]["remote_dir"]

POLL_INTERVAL = SETTINGS["receiver"]["polling_interval"]
CHUNK_SIZE = SETTINGS["receiver"]["chunk_size"]

REQUIRED_COLUMNS = {
    "src_ip", "dst_ip", "src_port",
    "dst_port", "protocol", "timestamp"
}
JAVA_COLUMNS = {
    "Src IP": "src_ip",
    "Dst IP": "dst_ip",
    "Src Port": "src_port",
    "Dst Port": "dst_port",
    "Protocol": "protocol",
    "Timestamp": "timestamp",
}
JAVA_HEADER = {*JAVA_COLUMNS, "Flow ID", "Flow Duration"}


def is_java_header(header):
    return JAVA_HEADER.issubset(header)


def initialize_database(db):
    db.execute("PRAGMA journal_mode=WAL")

    db.executescript("""
        CREATE TABLE IF NOT EXISTS flows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_file TEXT NOT NULL,
            byte_offset INTEGER NOT NULL,
            src_ip TEXT,
            dst_ip TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            protocol INTEGER,
            timestamp TEXT,
            features_json TEXT NOT NULL,
            received_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(source_file, byte_offset)
        );

        CREATE TABLE IF NOT EXISTS checkpoints (
            source_file TEXT PRIMARY KEY,
            byte_offset INTEGER NOT NULL,
            header_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS monitor_health (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            service_state TEXT NOT NULL,
            checked_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS receiver_status (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last_successful_poll TEXT NOT NULL
        );
    """)


def connect_ssh():
    client = paramiko.SSHClient()
    known_hosts = SETTINGS["monitor"].get("known_hosts")
    if known_hosts:
        client.load_host_keys(str(project_path(known_hosts)))
    else:
        client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    client.connect(
        hostname=SSH_HOST,
        port=SSH_PORT,
        username=SSH_USER,
        key_filename=str(SSH_KEY),
        look_for_keys=False,
        allow_agent=False,
        timeout=10,
    )

    return client


def list_remote_files(sftp):
    """Find production capture CSV files."""
    filenames = []

    for entry in sftp.listdir_attr(REMOTE_DIR):
        name = entry.filename

        if capture_time(name) is not None:
            filenames.append(name)

    return [
        str(PurePosixPath(REMOTE_DIR) / name)
        for name in sorted(filenames)
    ]


def receive_one_file(sftp, db, remote_file):
    state = db.execute(
        """
        SELECT byte_offset, header_json
        FROM checkpoints
        WHERE source_file = ?
        """,
        (remote_file,),
    ).fetchone()

    offset = state[0] if state else 0
    header = json.loads(state[1]) if state else None

    remote_size = sftp.stat(remote_file).st_size

    if remote_size < offset:
        raise RuntimeError(
            f"Remote file was truncated: {remote_file}"
        )

    if remote_size == offset:
        return 0

    with sftp.open(remote_file, "rb") as file:
        file.seek(offset)
        data = file.read(
            min(remote_size - offset, CHUNK_SIZE)
        )

    # Process only complete newline-terminated records.
    newline = data.rfind(b"\n")

    if newline < 0:
        return 0

    complete = data[:newline + 1]

    position = offset
    records = []

    for line in complete.splitlines(keepends=True):
        line_offset = position
        position += len(line)

        if not line.strip():
            continue

        values = next(csv.reader([
            line.decode("utf-8-sig")
        ]))

        if header is None:
            header = values

            if not (REQUIRED_COLUMNS.issubset(header) or is_java_header(header)):
                raise ValueError(
                    f"Invalid CSV header: {remote_file}"
                )
            continue

        if len(values) != len(header):
            raise ValueError(
                f"Invalid record in {remote_file} "
                f"at byte {line_offset}"
            )

        flow = dict(zip(header, values))
        if is_java_header(header):
            flow.update({target: flow[source] for source, target in JAVA_COLUMNS.items()})
            flow["extractor_revision"] = "java-cicflowmeter"
        records.append((line_offset, flow))

    # Atomic transaction: records + checkpoint.
    with db:
        for line_offset, flow in records:
            db.execute(
                """
                INSERT OR IGNORE INTO flows (
                    source_file, byte_offset,
                    src_ip, dst_ip, src_port,
                    dst_port, protocol, timestamp,
                    features_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    remote_file,
                    line_offset,
                    flow["src_ip"],
                    flow["dst_ip"],
                    int(flow["src_port"]),
                    int(flow["dst_port"]),
                    int(flow["protocol"]),
                    flow["timestamp"],
                    json.dumps(flow),
                ),
            )

        db.execute(
            """
            INSERT INTO checkpoints (
                source_file, byte_offset, header_json
            )
            VALUES (?, ?, ?)
            ON CONFLICT(source_file)
            DO UPDATE SET
                byte_offset = excluded.byte_offset,
                header_json = excluded.header_json
            """,
            (
                remote_file,
                position,
                json.dumps(header),
            ),
        )

    return len(records)



def receive_all_files(sftp, db):
    remote_files = list_remote_files(sftp)
    total = 0

    for remote_file in remote_files:
        try:
            count = receive_one_file(sftp, db, remote_file)

        except FileNotFoundError:
            # A completed CSV may have been deleted by cleanup
            # after the file list was retrieved.
            print(
                f"CSV disappeared during scan: "
                f"{Path(remote_file).name}"
            )
            continue

        total += count

        if count:
            print(
                f"{Path(remote_file).name}: "
                f"{count} new flows"
            )

    return total, len(remote_files)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DB_PATH) as db:
        initialize_database(db)

        print("Flow receiver V2 started.")
        print("Database:", DB_PATH)

        try:
            while True:
                try:
                    with connect_ssh() as ssh:
                        with ssh.open_sftp() as sftp:
                            total, file_count = receive_all_files(
                                sftp, db
                            )

                        # Check the Debian CICFlowMeter service.
                        _, stdout, _ = ssh.exec_command(
                            "systemctl is-active " + quote(SETTINGS["monitor"]["service_name"]),
                            timeout=10,
                        )

                        service_state = (
                            stdout.read().decode().strip()
                        )
                        stdout.channel.recv_exit_status()

                        valid_states = {
                            "active",
                            "inactive",
                            "failed",
                            "activating",
                            "deactivating",
                            "reloading",
                        }

                        if service_state not in valid_states:
                            service_state = "unknown"

                    # Update heartbeat only after a successful
                    # SSH/SFTP retrieval cycle.
                    with db:
                        db.execute("""
                            INSERT INTO receiver_status (
                                id, last_successful_poll
                            )
                            VALUES (1, CURRENT_TIMESTAMP)
                            ON CONFLICT(id)
                            DO UPDATE SET
                                last_successful_poll =
                                    excluded.last_successful_poll
                        """)

                        db.execute("""
                            INSERT INTO monitor_health (
                                id,
                                service_state,
                                checked_at
                            )
                            VALUES (
                                1,
                                ?,
                                CURRENT_TIMESTAMP
                            )
                            ON CONFLICT(id)
                            DO UPDATE SET
                                service_state =
                                    excluded.service_state,
                                checked_at =
                                    excluded.checked_at
                        """, (service_state,))


                    print(
                        f"CSV files: {file_count} | "
                        f"New flows: {total}"
                    )

                except (
                    OSError,
                    EOFError,
                    paramiko.SSHException,
                ) as error:
                    print("Connection error:", error)

                    if args.once:
                        raise

                if args.once:
                    break

                time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print("\nReceiver stopped.")


if __name__ == "__main__":
    main()
