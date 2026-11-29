
"""Rotating logs and bounded worker supervision."""

import logging
import os
import subprocess
import sys
import threading
import time

from logging.handlers import RotatingFileHandler
from pathlib import Path


def close_logger(logger):
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


def make_logger(name, path, max_bytes, backup_count):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("ids." + name)

    close_logger(logger)

    logger.setLevel(logging.INFO)
    logger.propagate = False

    handler = RotatingFileHandler(
        path,
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )

    handler.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s"
    ))

    logger.addHandler(handler)

    return logger


class Supervisor:

    def __init__(
        self,
        root,
        log_dir,
        commands,
        notify,
        max_bytes,
        backup_count,
        max_restarts,
        restart_delay,
    ):
        self.root = root
        self.log_dir = log_dir
        self.commands = commands
        self.notify = notify
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.max_restarts = max_restarts
        self.restart_delay = restart_delay

        self.workers = {}
        self.readers = {}
        self.loggers = {}

        self.restarts = {
            name: 0 for name in commands
        }

        self.stopping = False

    def read_output(self, name, process, logger):
        last_error = None

        try:
            with process.stdout as stream:
                for raw in stream:
                    line = raw.rstrip("\r\n")

                    if not line:
                        continue

                    if name == "Flow Receiver":
                        if line.startswith("Connection error:"):
                            logger.error(line)

                            if line != last_error:
                                self.notify(line)

                            last_error = line
                            continue

                        if line.startswith("CSV files:"):
                            if last_error is not None:
                                self.notify(
                                    "Receiver connection recovered."
                                )

                            last_error = None

                            if line.endswith("| New flows: 0"):
                                continue

                            self.notify(line)

                    logger.info(line)

                    if line.startswith("Batch:"):
                        self.notify(line)

        except Exception as error:
            logger.error("Log reader failed: %s", error)
            self.notify(f"[ERROR] {name} log reader: {error}")

    def start(self, name):
        stem, arguments = self.commands[name]

        if name not in self.loggers:
            self.loggers[name] = make_logger(
                stem,
                self.log_dir / (stem + ".log"),
                self.max_bytes,
                self.backup_count,
            )

        logger = self.loggers[name]

        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"

        process = subprocess.Popen(
            [sys.executable, "-u", *arguments],
            cwd=str(self.root),
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=env,
        )

        self.workers[name] = process

        reader = threading.Thread(
            target=self.read_output,
            args=(name, process, logger),
            daemon=True,
        )

        self.readers[name] = reader
        reader.start()

        logger.info("Worker started; PID=%s", process.pid)

        self.notify(
            f"[STARTED] {name} (PID: {process.pid})"
        )

    def start_all(self):
        for name in self.commands:
            self.start(name)

    def check(self):
        if self.stopping:
            return

        for name, process in list(self.workers.items()):
            status = process.poll()

            if status is None:
                continue

            self.readers[name].join(timeout=2)

            self.loggers[name].error(
                "Worker exited; code=%s", status
            )

            self.notify(
                f"[ERROR] {name} exited with code {status}"
            )

            if self.restarts[name] >= self.max_restarts:
                raise RuntimeError(
                    f"{name}: restart limit reached"
                )

            self.restarts[name] += 1

            self.notify(
                f"[RESTART] {name}: "
                f"{self.restarts[name]}/{self.max_restarts}"
            )

            time.sleep(self.restart_delay)

            if not self.stopping:
                self.start(name)

    def stop(self, graceful=False):
        self.stopping = True

        if self.workers:
            self.notify("Stopping application components...")

        if graceful:
            deadline = time.monotonic() + 5

            try:
                while time.monotonic() < deadline:
                    if all(
                        p.poll() is not None
                        for p in self.workers.values()
                    ):
                        break

                    time.sleep(0.2)

            except KeyboardInterrupt:
                pass

        for process in self.workers.values():
            if process.poll() is None:
                process.terminate()

        for name, process in self.workers.items():
            try:
                process.wait(timeout=5)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

            if name in self.readers:
                self.readers[name].join(timeout=3)

            self.notify(f"[STOPPED] {name}")

        for logger in self.loggers.values():
            close_logger(logger)

        if self.workers:
            self.notify("All managed processes stopped.")
