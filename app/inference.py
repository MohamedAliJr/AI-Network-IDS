"""Metadata-driven inference worker for AI-Network-IDS."""
import argparse
import hashlib
import json
import math
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from app.settings import SETTINGS, project_path
from app.binary_classifier import BinaryClassifier

BASE = Path(__file__).resolve().parent.parent
DEFAULT_DB = project_path(SETTINGS["database"]["path"])
DEFAULT_MODEL = project_path(SETTINGS["model"]["path"])
DEFAULT_ATTACK_MODEL = project_path(SETTINGS["model"]["attack_path"])

# Explicit aliases from the legacy model to the customized CICFlowMeter.
# Feature requirements are loaded from metadata.



def load_model(path, *, attack_only=False):
    path = Path(path)

    spec = json.loads(
        path.with_name("metadata.json").read_text(
            encoding="utf-8-sig"
        )
    )

    if spec["schema_version"] != 1:
        raise ValueError("Unsupported metadata schema")

    artifact_format = spec["artifact_format"]
    if artifact_format not in {"sklearn-joblib-dict", "supervised-autoencoder-npz"}:
        raise ValueError("Unsupported model format")

    if spec["model_file"] != path.name:
        raise ValueError("Model filename mismatch")

    if hashlib.sha256(path.read_bytes()).hexdigest() != spec["sha256"].lower():
        raise ValueError("Model checksum mismatch")

    features = list(spec["features"])

    if not features or len(set(features)) != len(features):
        raise ValueError("Invalid feature list")

    if set(features) != set(spec["feature_map"]):
        raise ValueError("Feature mapping mismatch")

    if not set(spec["time_groups"]).issubset(features):
        raise ValueError("Invalid time conversion features")

    valid_groups = {
        "duration", "flow_iat",
        "directional_iat", "active_idle"
    }

    if not set(spec["time_groups"].values()).issubset(valid_groups):
        raise ValueError("Unknown time conversion group")

    for rules in spec["revision_overrides"].values():
        if not set(rules["field_overrides"]).issubset(features):
            raise ValueError("Invalid feature override")
        if not set(rules["floor_features"]).issubset(features):
            raise ValueError("Invalid rounding rule")

    if artifact_format == "supervised-autoencoder-npz":
        model = BinaryClassifier(path, len(features), spec["classification_threshold"])
    else:
        # Load only trusted model artifacts.
        artifact = joblib.load(path)
        model = artifact["pipeline"]
        if list(artifact["features"]) != features:
            raise ValueError("Artifact feature order mismatch")
        if set(map(str, model.classes_)) != set(artifact["classes"]):
            raise ValueError("Artifact classes mismatch")

    if model.n_features_in_ != len(features):
        raise ValueError("Model input dimension mismatch")

    if hasattr(model, "feature_names_in_"):
        if list(model.feature_names_in_) != features:
            raise ValueError("Pipeline feature order mismatch")

    classes = [str(c) for c in model.classes_]

    if classes != spec["classes"]:
        raise ValueError("Model class order mismatch")

    if attack_only:
        if len(classes) < 2 or {"BENIGN", "MALICIOUS", "UNKNOWN_ATTACK"}.intersection(classes):
            raise ValueError("Invalid attack classifier classes")
        for field in ("classification_threshold", "minimum_margin"):
            if not 0 < float(spec[field]) <= 1:
                raise ValueError(f"Invalid attack classifier {field}")
    elif spec["normal_class"] != "BENIGN" or "BENIGN" not in classes:
        raise ValueError("Normal class must be BENIGN")

    for method in ("predict", "predict_proba"):
        if not callable(getattr(model, method, None)):
            raise ValueError(f"Model does not support {method}")

    return model, features, spec



def map_flow(raw, features, units, spec):
    flow = json.loads(raw)

    if not isinstance(flow, dict):
        raise ValueError("Flow JSON must be an object")

    if spec.get("extractor_revision") and flow.get("extractor_revision") != spec["extractor_revision"]:
        raise ValueError("Capture has no compatible inference features. Java CICFlowMeter CSV required.")

    mapping = spec["feature_map"]

    missing = sorted(
        {mapping[f] for f in features} - flow.keys()
    )

    if missing:
        raise ValueError(
            "Missing live fields: " + ", ".join(missing)
        )

    revision = flow.get("extractor_revision")

    rules = (
        spec["revision_overrides"].get(revision, {})
        if isinstance(revision, str) else {}
    )

    overrides = rules.get("field_overrides", {})
    floor_features = set(rules.get("floor_features", []))

    row = []

    for name in features:
        field = overrides.get(name, mapping[name])
        value = float(flow[field])

        if name in floor_features:
            value = float(math.floor(value))

        group = spec["time_groups"].get(name)
        unit = units[group] if group else None

        if unit == "seconds":
            value *= 1_000_000

        if not math.isfinite(value) or abs(value) > np.finfo(np.float32).max:
            raise ValueError(f"Invalid numerical value: {field}")

        row.append(value)

    return row


def initialize_predictions(db):
    with db:
        db.execute('''CREATE TABLE IF NOT EXISTS flow_predictions (
            flow_id INTEGER PRIMARY KEY,
            profile TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('predicted', 'error')),
            predicted_label TEXT,
            model_score REAL,
            random_forest_score REAL,
            error_message TEXT,
            predicted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (flow_id) REFERENCES flows(id) ON DELETE CASCADE
        )''')
        columns = {row[1] for row in db.execute("PRAGMA table_info(flow_predictions)")}
        if "random_forest_score" not in columns:
            db.execute("ALTER TABLE flow_predictions ADD COLUMN random_forest_score REAL")


def attack_verdicts(forest, features, spec):
    probabilities = forest.predict_proba(features)
    ordered = np.sort(probabilities, axis=1)
    confident = (ordered[:, -1] >= spec["classification_threshold"]) & (
        ordered[:, -1] - ordered[:, -2] >= spec["minimum_margin"])
    winners = forest.classes_[probabilities.argmax(axis=1)]
    verdicts = np.where(confident, winners, "UNKNOWN_ATTACK")
    if sql_rule := spec.get("sql_injection_rule"):
        sql_index = list(forest.classes_).index("SQL Injection")
        others = np.delete(probabilities, sql_index, axis=1).max(axis=1)
        sql_vote = probabilities[:, sql_index]
        carries_payload = features["Total Length of Fwd Packet"].gt(0) & features["Total Length of Bwd Packet"].gt(0)
        qualifies = carries_payload & (sql_vote >= sql_rule["threshold"]) & (
            sql_vote - others >= sql_rule["minimum_margin"])
        verdicts[verdicts == "SQL Injection"] = "UNKNOWN_ATTACK"
        eligible = verdicts == "UNKNOWN_ATTACK"
        verdicts[eligible & qualifies] = "SQL Injection"
    scores = ordered[:, -1].copy()
    # An unnamed alert reports the strongest known-class score.
    if sql_rule:
        selected_sql = verdicts == "SQL Injection"
        scores[selected_sql] = sql_vote[selected_sql]
    return verdicts, scores


def classify_batch(rows, model, features, units, spec, attack=None):
    valid_ids, mapped, results = [], [], []
    for flow_id, raw in rows:
        try:
            mapped.append(map_flow(raw, features, units, spec))
            valid_ids.append(flow_id)
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            results.append((flow_id, 'error', None, None, str(exc), None))
    if mapped:
        X = pd.DataFrame(mapped, columns=features)
        # Some historical pipelines were fitted on arrays rather than DataFrames.
        model_input = X if hasattr(model, 'feature_names_in_') else X.to_numpy()
        probabilities = model.predict_proba(model_input)
        if isinstance(model, BinaryClassifier):
            labels = model.labels_from_probabilities(probabilities)
        else:
            labels = model.predict(model_input)
        attack_predictions = {}
        if attack is not None:
            forest, attack_features, attack_spec = attack
            if attack_features != features or any(attack_spec[key] != spec[key] for key in
                    ("feature_map", "time_groups", "revision_overrides")):
                raise ValueError("Attack model feature schema differs from the binary model")
            hits = np.flatnonzero(labels == "MALICIOUS")
            if len(hits):
                names, scores = attack_verdicts(forest, X.iloc[hits], attack_spec)
                attack_predictions = {
                    valid_ids[i]: (str(name), float(score))
                    for i, name, score in zip(hits, names, scores)
                }
        class_index = {label: i for i, label in enumerate(model.classes_)}
        for flow_id, label, prob in zip(valid_ids, labels, probabilities):
            verdict, forest_score = attack_predictions.get(flow_id, (str(label), None))
            results.append((flow_id, 'predicted', verdict, float(prob[class_index[label]]), None, forest_score))
    return sorted(results)


def write_batch(db, results, profile):
    with db:
        db.executemany('''INSERT INTO flow_predictions
            (flow_id, profile, status, predicted_label, model_score, error_message, random_forest_score)
            SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM flows WHERE id = ?)
            ON CONFLICT(flow_id) DO UPDATE SET
                profile=excluded.profile, status=excluded.status,
                predicted_label=excluded.predicted_label, model_score=excluded.model_score,
                error_message=excluded.error_message, random_forest_score=excluded.random_forest_score,
                predicted_at=CURRENT_TIMESTAMP''',
            [(fid, profile, status, label, score, err, forest_score, fid)
             for fid, status, label, score, err, forest_score in results])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, default=DEFAULT_MODEL)
    parser.add_argument('--db', type=Path, default=DEFAULT_DB)
    parser.add_argument('--dry-run', action='store_true', help='Read latest flows without writing anything')
    parser.add_argument('--once', action='store_true', help='Process one batch and exit')
    parser.add_argument('--limit', type=int, default=SETTINGS["inference"]["batch_size"], help='Maximum rows per batch')
    for arg in ('duration', 'flow-iat', 'directional-iat', 'active-idle'):
        parser.add_argument(f'--{arg}-unit', choices=['seconds', 'microseconds'], default=SETTINGS["inference"]["units"][arg.replace("-", "_")])
    args = parser.parse_args()
    if args.limit < 1:
        parser.error('--limit must be positive')
    units = {key: getattr(args, key + '_unit') for key in ('duration', 'flow_iat', 'directional_iat', 'active_idle')}
    if not args.model.is_file() or not args.db.is_file():
        parser.error(f'Model and database must exist. Model={args.model}; database={args.db}')
    model, features, spec = load_model(args.model)
    attack = load_model(DEFAULT_ATTACK_MODEL, attack_only=True) if args.model.resolve() == DEFAULT_MODEL else None
    digest = hashlib.sha256(args.model.with_name("metadata.json").read_bytes())
    if attack is not None:
        digest.update(DEFAULT_ATTACK_MODEL.with_name("metadata.json").read_bytes())
        print("Attack classifier:", attack[2]["model_version"], flush=True)
    fingerprint = digest.hexdigest()[:16]
    profile = 'metadata-v2/' + fingerprint + '/' + ','.join(f'{k}={v}' for k, v in units.items())
    print('AI MODEL INFERENCE — PROVISIONAL', flush=True)
    print('Model version:', spec['model_version'], flush=True)
    print('Model:', args.model, '\nDatabase:', args.db, '\nFeatures:', len(features), '\nClasses:', list(model.classes_), '\nInput time units:', units, flush=True)
    print('No feature compatibility or detection accuracy guarantee.', flush=True)
    mode = 'ro' if args.dry_run else 'rw'
    uri = args.db.resolve().as_uri() + '?mode=' + mode
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
        if not args.dry_run:
            db.execute('PRAGMA foreign_keys=ON')
            initialize_predictions(db)
        try:
            while True:
                if args.dry_run:
                    rows = db.execute('SELECT id, features_json FROM flows ORDER BY id DESC LIMIT ?', (args.limit,)).fetchall()
                else:
                    rows = db.execute('''SELECT f.id, f.features_json FROM flows f
                        LEFT JOIN flow_predictions p ON p.flow_id=f.id
                        WHERE p.flow_id IS NULL OR p.profile<>?
                        ORDER BY f.id LIMIT ?''', (profile, args.limit)).fetchall()
                results = classify_batch(rows, model, features, units, spec, attack)
                for fid, status, label, score, err, _ in results:
                    print(f'Flow #{fid}: {label} | model score={score:.4f}' if status == 'predicted' else f'Flow #{fid}: ERROR | {err}', flush=True)
                if not args.dry_run and results:
                    write_batch(db, results, profile)
                if results or args.dry_run or args.once:
                    errors = sum(r[1] == 'error' for r in results)
                    print(f'Batch: {len(results)-errors} predicted, {errors} errors' + (' | DRY RUN: no database writes' if args.dry_run else ''), flush=True)
                if args.dry_run or args.once:
                    break
                if not results:
                    time.sleep(SETTINGS["inference"]["polling_interval"])
        except KeyboardInterrupt:
            print('\nInference stopped.')


if __name__ == '__main__':
    main()
