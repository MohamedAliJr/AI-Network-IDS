import csv
from typing import Protocol

import requests

import os
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4


class OutputWriter(Protocol):
    def write(self, data: dict) -> None:
        raise NotImplementedError


class CSVWriter(OutputWriter):
    def __init__(self, output_file) -> None:
        self.file = open(output_file, "w")
        self.line = 0
        self.writer = csv.writer(self.file)

    def write(self, data: dict) -> None:
        if self.line == 0:
            self.writer.writerow(data.keys())

        self.writer.writerow(data.values())
        self.file.flush()
        self.line += 1

    def __del__(self):
        self.file.close()

class RotatingCSVWriter(OutputWriter):
    def __init__(self, output_file, max_records):
        self.directory = Path(output_file).parent
        self.directory.mkdir(parents=True, exist_ok=True)

        self.max_records = max_records
        self.file = None
        self.writer = None
        self.current_path = None
        self.columns = None
        self.records_in_file = 0

    def _finalize_current_file(self):
        """Close a CSV and mark it as completed."""
        if self.file is None:
            return

        self.file.flush()
        os.fsync(self.file.fileno())
        self.file.close()

        marker = self.current_path.with_name(
            self.current_path.name + ".done"
        )

        # The marker is created only after the CSV is closed.
        marker.touch(exist_ok=False)

        self.file = None
        self.writer = None
        self.current_path = None

    def open_new_file(self):
        # Finalize the previous CSV before rotating.
        self._finalize_current_file()

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d-%H%M%S-%f")

        filename = (
            f"flows-{timestamp}-{uuid4().hex}.csv"
        )

        path = self.directory / filename

        self.file = path.open(
            "x", newline="", encoding="utf-8"
        )

        self.current_path = path
        self.writer = csv.writer(self.file)
        self.records_in_file = 0

        self.writer.writerow(self.columns)
        self.file.flush()

    def write(self, data: dict) -> None:
        columns = list(data.keys())

        if self.columns is None:
            self.columns = columns
        elif columns != self.columns:
            raise ValueError("Flow CSV schema changed")

        if (
            self.file is None
            or self.records_in_file >= self.max_records
        ):
            self.open_new_file()

        self.writer.writerow(
            [data[column] for column in self.columns]
        )

        self.file.flush()
        self.records_in_file += 1

    def close(self):
        """Finalize the last CSV on graceful shutdown."""
        self._finalize_current_file()

    def __del__(self):
        # Emergency fallback: close the handle, but do not
        # mark the file completed without explicit finalization.
        file = getattr(self, "file", None)
        if file is not None and not file.closed:
            file.close()
class HttpWriter(OutputWriter):
    def __init__(self, output_url) -> None:
        self.url = output_url
        self.session = requests.Session()

    def write(self, data):
        try:
            resp = self.session.post(self.url, json=data, timeout=5)
            resp.raise_for_status()  # raise if not 2xx
        except Exception:
            self.logger.exception("HTTPWriter failed posting flow")

    def __del__(self):
        self.session.close()


def output_writer_factory(output_mode, output) -> OutputWriter:
    match output_mode:
        case "url":
            return HttpWriter(output)
        case "csv":
            rotation = os.environ.get("CICFLOW_ROTATE_RECORDS")

            if rotation is not None:
                max_records = int(rotation)

                if max_records < 1:
                    raise ValueError(
                        "CICFLOW_ROTATE_RECORDS must be positive"
                    )

                return RotatingCSVWriter(output, max_records)

            return CSVWriter(output)
        case _:
            raise RuntimeError("no output_mode provided")
