
"""Central application configuration."""

import os
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent.parent
configured_path = os.environ.get("IDS_CONFIG_PATH")
CONFIG_PATH = Path(configured_path).resolve() if configured_path else ROOT / "config" / "settings.yaml"


def project_path(value):
    path = Path(value).expanduser()

    if not path.is_absolute():
        path = ROOT / path

    return path.resolve()


def load_settings():
    with CONFIG_PATH.open(encoding="utf-8-sig") as file:
        settings = yaml.safe_load(file)

    if not isinstance(settings, dict):
        raise ValueError("Invalid configuration")

    positive = [
        ("receiver", "polling_interval"),
        ("receiver", "chunk_size"),
        ("inference", "batch_size"),
        ("inference", "polling_interval"),
        ("dashboard", "refresh_seconds"),
        ("dashboard", "health_stale_seconds"),
        ("logging", "max_bytes"),
        ("logging", "backup_count"),
        ("supervisor", "max_restarts"),
        ("supervisor", "restart_delay_seconds"),
    ]

    for section, key in positive:
        value = settings[section][key]

        if type(value) is not int or value <= 0:
            raise ValueError(
                f"{section}.{key} must be a positive integer"
            )

    for section, key in [
        ("monitor", "ssh_port"),
        ("dashboard", "port"),
    ]:
        value = settings[section][key]

        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError(f"Invalid port: {section}.{key}")

    units = settings["inference"]["units"]

    if set(units) != {
        "duration", "flow_iat",
        "directional_iat", "active_idle"
    }:
        raise ValueError("Invalid time unit configuration")

    if any(
        value not in {"seconds", "microseconds"}
        for value in units.values()
    ):
        raise ValueError("Unsupported time unit")

    return settings


SETTINGS = load_settings()
