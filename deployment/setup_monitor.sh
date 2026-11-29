#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"

INTERFACE="${1:-enp0s8}"
MONITOR_USER="$(id -un)"
MONITOR_GROUP="$(id -gn)"

if [[ "$EUID" -eq 0 ]]; then
    echo "Run this installer as a regular user."
    exit 1
fi

if [[ ! "$ROOT" =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
    echo "Unsupported installation path."
    exit 1
fi

if [[ ! "$MONITOR_USER" =~ ^[a-zA-Z0-9_.-]+$ ]] ||
   [[ ! "$MONITOR_GROUP" =~ ^[a-zA-Z0-9_.-]+$ ]]; then
    echo "Unsupported user or group name."
    exit 1
fi

if [[ ! "$INTERFACE" =~ ^[a-zA-Z0-9_.:-]+$ ]]; then
    echo "Invalid interface name."
    exit 1
fi

echo "========================================"
echo "     AI NETWORK IDS - MONITOR SETUP"
echo "========================================"

echo "Installation path: $ROOT"
echo "User: $MONITOR_USER"
echo "Interface: $INTERFACE"

ip link show dev "$INTERFACE" >/dev/null

echo "[OK] Monitoring interface exists"

python3 -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3,13) else 1)'

python3 --version

test -d "$ROOT/vendor/cicflowmeter"
test -f "$ROOT/requirements-monitor.txt"
test -f "$ROOT/deployment/ai-flow-monitor.service.in"

echo "[OK] Required files present"

echo "[INFO] Creating monitoring environment..."

python3 -m venv "$ROOT/.venv"

PYTHON="$ROOT/.venv/bin/python"

echo "[INFO] Installing monitoring dependencies..."

"$PYTHON" -m pip install --quiet \
    -r "$ROOT/requirements-monitor.txt"

"$PYTHON" -m pip check

echo "[OK] Dependencies verified"

"$PYTHON" -m compileall -q \
    "$ROOT/vendor/cicflowmeter"

PYTHONPATH="$ROOT/vendor" "$PYTHON" - <<'PY'
from pathlib import Path
import importlib.util
import numpy
import scipy
import scapy
import requests
import cicflowmeter

package = Path(cicflowmeter.__file__).resolve()
spec = importlib.util.find_spec("cicflowmeter.sniffer")

assert spec is not None
assert package.parent.name == "cicflowmeter"
assert package.parent.parent.name == "vendor"

print("CICFlowMeter:", package)
print("NumPy:", numpy.__version__)
print("SciPy:", scipy.__version__)
print("Scapy:", scapy.__version__)
print("Requests:", requests.__version__)
print("[OK] Customized CICFlowMeter available")
PY

mkdir -p "$ROOT/live"
mkdir -p "$ROOT/deployment/generated"

sed \
    -e "s|@ROOT@|$ROOT|g" \
    -e "s|@USER@|$MONITOR_USER|g" \
    -e "s|@GROUP@|$MONITOR_GROUP|g" \
    -e "s|@INTERFACE@|$INTERFACE|g" \
    "$ROOT/deployment/ai-flow-monitor.service.in" \
    > "$ROOT/deployment/generated/ai-flow-monitor.service"

echo "[OK] Systemd configuration generated"

systemd-analyze verify \
    "$ROOT/deployment/generated/ai-flow-monitor.service"

echo "[OK] Systemd configuration verified"

echo ""
echo "[OK] MONITOR PREPARATION COMPLETE"
echo "The existing monitoring service has not been modified."
echo "The new service is not installed or started."
