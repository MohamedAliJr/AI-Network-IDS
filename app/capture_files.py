"""Recognize production capture filenames and their lab-local capture times."""
from datetime import datetime
import re

JAVA_CSV = re.compile(r"live-java-(\d{8}-\d{6})(?:-[0-9a-f]{8,32})?_Flow\.csv")


def capture_time(path):
    name = path.rsplit("/", 1)[-1]
    match = JAVA_CSV.fullmatch(name)
    if match:
        try:
            return datetime.strptime(match[1], "%Y%m%d-%H%M%S")
        except ValueError:
            pass
    return None
