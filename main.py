"""Main application supervisor for AI Network IDS."""

import argparse
import msvcrt
import socket
import sqlite3
import subprocess
import sys
import time

from pathlib import Path
from contextlib import closing, contextmanager

try:
    from app.settings import SETTINGS, project_path
except Exception as error:
    print(f'[FAILED] Configuration: {error}', file=sys.stderr)
    raise SystemExit(1)

import logging
from app.runtime import Supervisor, make_logger, close_logger

ROOT = Path(__file__).resolve().parent
DB_PATH = project_path(SETTINGS["database"]["path"])
DATA_DIR = DB_PATH.parent
LOCK_PATH = DATA_DIR / "launcher.lock"
DEFAULT_PORT = SETTINGS["dashboard"]["port"]



def log(message):
    timestamp = time.strftime("%H:%M:%S")
    print(f"[{timestamp}] {message}", flush=True)

    logger = logging.getLogger("ids.launcher")

    if logger.handlers:
        logger.info(message)


@contextmanager
def instance_lock():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    with LOCK_PATH.open("a+b") as lock:
        if LOCK_PATH.stat().st_size == 0:
            lock.write(b"0")
            lock.flush()

        lock.seek(0)

        try:
            msvcrt.locking(
                lock.fileno(),
                msvcrt.LK_NBLCK,
                1
            )
        except OSError as error:
            raise RuntimeError(
                "Another IDS launcher is already running."
            ) from error

        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(
                lock.fileno(),
                msvcrt.LK_UNLCK,
                1
            )


def verify_port(port):
    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as server:
        server.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_EXCLUSIVEADDRUSE,
            1
        )

        try:
            server.bind(("127.0.0.1", port))
        except OSError as error:
            raise RuntimeError(
                f"Dashboard port {port} is unavailable."
            ) from error


def initialize_database():
    from app.receiver import initialize_database as init_flows
    from app.inference import initialize_predictions

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(DB_PATH)) as db:
        db.execute("PRAGMA foreign_keys=ON")

        init_flows(db)
        initialize_predictions(db)

    log("[OK] Database initialized")









def run_application(port):
    supervisor = None
    launcher_logger = None
    graceful_shutdown = False

    try:
        log_settings = SETTINGS["logging"]
        recovery = SETTINGS["supervisor"]

        log_dir = project_path(
            log_settings["directory"]
        )

        launcher_logger = make_logger(
            "launcher",
            log_dir / "launcher.log",
            log_settings["max_bytes"],
            log_settings["backup_count"],
        )

        print("=" * 55)
        print("            AI NETWORK IDS")
        print("=" * 55)

        log(f"Project: {ROOT}")
        log(f"Python: {sys.executable}")
        log(f"Logs: {log_dir}")

        required = [
            ROOT / "app" / "receiver.py",
            ROOT / "app" / "inference.py",
            ROOT / "app" / "dashboard.py",
            project_path(SETTINGS["model"]["path"]),
            project_path(
                SETTINGS["model"]["path"]
            ).with_name("metadata.json"),
        ]

        for path in required:
            if not path.is_file():
                raise FileNotFoundError(path)

        verify_port(port)
        initialize_database()

        commands = {
            "Flow Receiver": (
                "receiver",
                ["-m", "app.receiver"],
            ),
            "AI Inference": (
                "inference",
                ["-m", "app.inference"],
            ),
            "Dashboard": (
                "dashboard",
                [
                    "-m", "streamlit", "run",
                    str(ROOT / "app" / "dashboard.py"),
                    "--server.address", "127.0.0.1",
                    "--server.port", str(port),
                    "--server.headless", "true",
                ],
            ),
        }

        supervisor = Supervisor(
            ROOT,
            log_dir,
            commands,
            log,
            log_settings["max_bytes"],
            log_settings["backup_count"],
            recovery["max_restarts"],
            recovery["restart_delay_seconds"],
        )

        supervisor.start_all()

        log("All three components launched.")
        log(f"Dashboard: http://127.0.0.1:{port}")
        log("Open the dashboard once Streamlit is ready.")
        log("Press Ctrl+C to stop the application.")

        while True:
            supervisor.check()
            time.sleep(1)

    except KeyboardInterrupt:
        graceful_shutdown = True
        log("Shutdown requested by user.")
        return 0

    except Exception as error:
        log(f"[ERROR] {error}")
        return 1

    finally:
        try:
            if supervisor is not None:
                supervisor.stop(
                    graceful=graceful_shutdown
                )
        finally:
            if launcher_logger is not None:
                close_logger(launcher_logger)


def main():
    parser = argparse.ArgumentParser(
        description="Launch AI Network IDS"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="Local dashboard port"
    )

    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Verify system without starting workers"
    )

    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("Invalid dashboard port")

    try:
        with instance_lock():
            from app.preflight import run_checks

            if not run_checks(args.port, verify_port):
                return 1

            if args.check_only:
                log("Verification completed. No workers launched.")
                return 0

            return run_application(args.port)

    except (RuntimeError, OSError) as error:
        log(f"[ERROR] {error}")
        return 1

    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
