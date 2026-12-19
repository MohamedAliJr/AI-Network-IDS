"""Verify a newly bootstrapped lab using the normal receiver and inference."""
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

from streamlit.testing.v1 import AppTest

from app.inference import DEFAULT_DB, initialize_predictions
from app.receiver import initialize_database

with closing(sqlite3.connect(DEFAULT_DB)) as db:
    initialize_database(db)
    initialize_predictions(db)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        subprocess.run([sys.executable, "-m", "app.receiver", "--once"], check=True)
        flows = db.execute("""
            SELECT id FROM flows
            WHERE src_ip='10.10.50.10' AND dst_ip='10.10.50.20' AND dst_port=80
        """).fetchall()
        if flows:
            break
        time.sleep(3)
    else:
        raise SystemExit("The smoke-test HTTP flow did not arrive through SFTP.")

    subprocess.run([sys.executable, "-m", "app.inference", "--once", "--limit", "10000"], check=True)
    predictions = [
        db.execute(
            "SELECT predicted_label FROM flow_predictions WHERE flow_id=?", row
        ).fetchone()
        for row in flows
    ]
    if any(row != ("BENIGN",) for row in predictions):
        raise SystemExit(f"Smoke-test HTTP predictions were not all BENIGN: {predictions}")
dashboard_path = Path(__file__).resolve().parents[1] / "app" / "dashboard.py"
app = AppTest.from_file(str(dashboard_path), default_timeout=30).run()
if app.exception:
    raise SystemExit(f"Dashboard smoke test failed: {app.exception}")
predictions = next(table.value for table in app.dataframe if "predicted_label" in table.value)
ids = {row[0] for row in flows}
shown = predictions[predictions.id.isin(ids)]
if set(shown.id) != ids or not shown.predicted_label.eq("BENIGN").all():
    raise SystemExit("The dashboard did not display all smoke-test flows as BENIGN.")
print(f"Smoke test passed: {len(flows)} HTTP flow(s) arrived through SFTP and appeared as BENIGN.")
