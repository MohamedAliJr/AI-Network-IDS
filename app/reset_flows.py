"""Reset flow IDs while preserving receiver checkpoints."""
import argparse
from contextlib import closing
import sqlite3

from app.settings import SETTINGS, project_path


def reset_flow_ids(db, *, clear=False):
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("PRAGMA defer_foreign_keys=ON")
        if clear:
            db.execute("DELETE FROM flow_predictions")
            db.execute("DELETE FROM flows")
        else:
            ids = [row[0] for row in db.execute("SELECT id FROM flows ORDER BY id")]
            changes = [(old, new) for new, old in enumerate(ids, 1) if old != new]
            for table, column in (("flows", "id"), ("flow_predictions", "flow_id")):
                statement = f"UPDATE {table} SET {column}=? WHERE {column}=?"
                db.executemany(statement, [(-new, old) for old, new in changes])
                db.executemany(statement, [(new, -new) for old, new in changes])
        db.execute("DELETE FROM sqlite_sequence WHERE name='flows'")
        db.execute("""
            INSERT INTO sqlite_sequence(name, seq)
            SELECT 'flows', MAX(id) FROM flows HAVING COUNT(*) > 0
        """)
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise sqlite3.IntegrityError("Flow reset would leave an invalid prediction reference")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("clear", "renumber"))
    args = parser.parse_args()
    path = project_path(SETTINGS["database"]["path"])
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=10)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        reset_flow_ids(db, clear=args.action == "clear")
        print(db.execute("SELECT COUNT(*), MIN(id), MAX(id) FROM flows").fetchone())


if __name__ == "__main__":
    main()
