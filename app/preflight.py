
"""Application startup verification."""

import importlib
import sqlite3
import stat
import subprocess
import sys

from contextlib import closing
from shlex import quote

from app.settings import SETTINGS, ROOT, project_path


def check_dependencies():
    modules = [
        "numpy",
        "pandas",
        "scipy",
        "sklearn",
        "joblib",
        "paramiko",
        "streamlit",
        "altair",
        "yaml",
    ]

    if sys.version_info[:2] != (3, 13):
        raise RuntimeError(
            "This deployment requires Python 3.13"
        )

    for name in modules:
        importlib.import_module(name)

    result = subprocess.run(
        [sys.executable, "-m", "pip", "check"],
        capture_output=True,
        text=True,
        timeout=60,
    )

    if result.returncode != 0:
        raise RuntimeError(
            result.stdout.strip()
            or result.stderr.strip()
            or "Dependency check failed"
        )

    return (
        f"Python {sys.version.split()[0]}; "
        "all required modules available"
    )


def check_configuration():
    monitor = SETTINGS["monitor"]

    for name in (
        "ssh_host",
        "ssh_user",
        "ssh_key",
        "remote_dir",
        "service_name",
    ):
        value = monitor[name]

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Invalid monitor setting: {name}"
            )

    if not monitor["remote_dir"].startswith("/"):
        raise ValueError(
            "Remote directory must be an absolute Linux path"
        )

    db_path = project_path(
        SETTINGS["database"]["path"]
    )

    model_path = project_path(
        SETTINGS["model"]["path"]
    )

    if db_path == model_path:
        raise ValueError(
            "Database and model paths must be different"
        )

    return "Central settings validated"


def check_model():
    from app.inference import DEFAULT_ATTACK_MODEL, DEFAULT_MODEL, load_model

    if not DEFAULT_MODEL.is_file():
        raise FileNotFoundError(DEFAULT_MODEL)

    metadata = DEFAULT_MODEL.with_name(
        "metadata.json"
    )

    if not metadata.is_file():
        raise FileNotFoundError(metadata)

    model, features, spec = load_model(
        DEFAULT_MODEL
    )

    description = (
        f"{spec['model_name']} "
        f"{spec['model_version']}; "
        f"{len(features)} features; "
        f"{len(model.classes_)} classes"
    )
    _, attack_features, attack_spec = load_model(DEFAULT_ATTACK_MODEL, attack_only=True)
    if attack_features != features or any(
        attack_spec[key] != spec[key] for key in ("feature_map", "time_groups", "revision_overrides")
    ):
        raise ValueError("Attack and binary model feature schemas differ")
    description += f"; Attack classifier: {attack_spec['model_version']}"
    return description


def check_database():
    from app.receiver import initialize_database
    from app.inference import initialize_predictions

    path = project_path(
        SETTINGS["database"]["path"]
    )

    # Build the expected schema without writing to disk.
    with closing(sqlite3.connect(":memory:")) as memory:
        initialize_database(memory)
        initialize_predictions(memory)

        expected = {}

        for (table,) in memory.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
              AND name NOT LIKE 'sqlite_%'
        """):
            expected[table] = {
                row[1]
                for row in memory.execute(
                    f"PRAGMA table_info({table})"
                )
            }

    if not path.exists():
        return (
            "New database will be initialized "
            "during startup"
        )

    if not path.is_file():
        raise RuntimeError(
            f"Invalid database path: {path}"
        )

    uri = path.resolve().as_uri() + "?mode=ro"

    with closing(sqlite3.connect(
        uri, uri=True, timeout=10
    )) as db:

        integrity = db.execute(
            "PRAGMA quick_check"
        ).fetchall()

        if integrity != [("ok",)]:
            raise RuntimeError(
                f"SQLite integrity check failed: {integrity}"
            )

        existing = {
            row[0]
            for row in db.execute("""
                SELECT name FROM sqlite_master
                WHERE type = 'table'
            """)
        }

        for table, columns in expected.items():

            if table not in existing:
                continue

            actual = {
                row[1]
                for row in db.execute(
                    f"PRAGMA table_info({table})"
                )
            }

            missing = columns - actual
            if table == "flow_predictions":
                # Startup adds this nullable score column to older databases.
                missing.discard("random_forest_score")

            if missing:
                raise RuntimeError(
                    f"Missing columns in {table}: "
                    + ", ".join(sorted(missing))
                )

    return "SQLite integrity and existing columns verified"


def check_monitor():
    from app.receiver import connect_ssh, list_remote_files, SSH_KEY

    monitor = SETTINGS["monitor"]

    if not SSH_KEY.is_file():
        raise FileNotFoundError(
            f"SSH private key not found: {SSH_KEY}"
        )

    with connect_ssh() as ssh:

        print(
            "[OK] SSH authentication and host key",
            flush=True
        )

        command = (
            "systemctl is-active "
            + quote(monitor["service_name"])
        )

        _, stdout, stderr = ssh.exec_command(
            command,
            timeout=10
        )

        state = stdout.read().decode().strip()
        status = stdout.channel.recv_exit_status()

        if status != 0 or state != "active":
            raise RuntimeError(
                f"Monitoring service is not active: "
                f"{state or 'unknown'}"
            )

        print(
            "[OK] Monitoring service is active",
            flush=True
        )

        with ssh.open_sftp() as sftp:

            sftp.get_channel().settimeout(10)

            remote = monitor["remote_dir"]

            info = sftp.stat(remote)

            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError(
                    f"Invalid remote directory: {remote}"
                )

            csv_count = len(list_remote_files(sftp))

    return (
        f"Remote flow directory accessible; "
        f"{csv_count} production CSV files"
    )


def run_checks(port, check_port):

    print("\n" + "=" * 55)
    print("           SYSTEM PREFLIGHT CHECKS")
    print("=" * 55, flush=True)

    checks = [
        (
            "Python environment",
            check_dependencies
        ),
        (
            "Configuration",
            check_configuration
        ),
        (
            "Model bundle",
            check_model
        ),
        (
            "Database",
            check_database
        ),
        (
            "Dashboard port",
            lambda: check_port(port)
        ),
        (
            "LAB-MONITOR",
            check_monitor
        ),
    ]

    for name, function in checks:

        print(f"Checking {name}...", flush=True)

        try:
            details = function()

        except Exception as error:
            print(
                f"[FAILED] {name}: {error}",
                flush=True
            )

            print(
                "Startup cancelled. No workers launched.",
                flush=True
            )

            return False

        print(
            f"[OK] {name}"
            + (f": {details}" if details else ""),
            flush=True
        )

    print("=" * 55)
    print("[OK] ALL PREFLIGHT CHECKS PASSED")
    print("=" * 55, flush=True)

    return True
