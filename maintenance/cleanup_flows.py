
import argparse
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path

from app.receiver import connect_ssh

from app.settings import SETTINGS, project_path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE = project_path(SETTINGS["database"]["path"])

REMOTE_DIR = SETTINGS["monitor"]["remote_dir"]
RETENTION_DAYS = SETTINGS["maintenance"]["retention_days"]


def get_checkpoints():
    with closing(sqlite3.connect(DATABASE)) as db:
        return dict(
            db.execute(
                "SELECT source_file, byte_offset FROM checkpoints"
            ).fetchall()
        )


def classify_file(name, entry, marker, checkpoints, cutoff):
    path = f"{REMOTE_DIR}/{name}"

    if name == "pilot.csv":
        return "PRESERVE - legacy file"

    if not name.startswith("flows-"):
        return "SKIP - unknown filename"

    if marker is None:
        return "PROTECTED - no completion marker"

    if not stat.S_ISREG(marker.st_mode):
        return "PROTECTED - invalid marker"

    if path not in checkpoints:
        return "PROTECTED - not imported"

    if checkpoints[path] != entry.st_size:
        return "PROTECTED - checkpoint mismatch"

    if max(entry.st_mtime, marker.st_mtime) > cutoff:
        return "WAIT - retention period"

    return "ELIGIBLE - dry run only"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Delete eligible completed CSV files after confirmation",
    )
    args = parser.parse_args()

    if not DATABASE.is_file():
        raise FileNotFoundError(DATABASE)

    checkpoints = get_checkpoints()
    cutoff = time.time() - RETENTION_DAYS * 86400

    with connect_ssh() as ssh:
        with ssh.open_sftp() as sftp:
            entries = {
                entry.filename: entry
                for entry in sftp.listdir_attr(REMOTE_DIR)
            }

            print("CSV Cleanup")
            print("Retention:", RETENTION_DAYS, "days")
            print(
                "Mode:",
                "APPLY - confirmation required"
                if args.apply else "DRY RUN",
            )
            print("-" * 55)

            eligible = []

            for name, entry in sorted(entries.items()):
                if not name.endswith(".csv"):
                    continue

                if not stat.S_ISREG(entry.st_mode):
                    continue

                marker = entries.get(name + ".done")

                status = classify_file(
                    name,
                    entry,
                    marker,
                    checkpoints,
                    cutoff,
                )

                print(name)
                print(f"  Size: {entry.st_size} bytes")
                print(f"  Marker: {'Yes' if marker else 'No'}")
                print(f"  Status: {status}")

                if status == "ELIGIBLE - dry run only":
                    eligible.append(name)

            print("-" * 55)
            print("Eligible files:", len(eligible))

            if not args.apply:
                print("DRY RUN: No files deleted.")
                return

            if not eligible:
                print("No eligible files to delete.")
                return

            confirmation = input(
                "Type DELETE to confirm removal: "
            )

            if confirmation != "DELETE":
                print("Cancelled. No files deleted.")
                return

            deleted = 0

            for name in eligible:
                path = f"{REMOTE_DIR}/{name}"
                marker_path = path + ".done"

                try:
                    # Re-read both remote files before deletion.
                    current_file = sftp.lstat(path)
                    current_marker = sftp.lstat(marker_path)

                    if not (
                        stat.S_ISREG(current_file.st_mode)
                        and stat.S_ISREG(current_marker.st_mode)
                    ):
                        print("SKIPPED - invalid file:", name)
                        continue

                    # Re-read SQLite checkpoint.
                    with closing(
                        sqlite3.connect(DATABASE)
                    ) as db:
                        row = db.execute(
                            """
                            SELECT byte_offset
                            FROM checkpoints
                            WHERE source_file = ?
                            """,
                            (path,),
                        ).fetchone()

                    current_checkpoints = (
                        {path: row[0]} if row else {}
                    )

                    status = classify_file(
                        name,
                        current_file,
                        current_marker,
                        current_checkpoints,
                        time.time() - RETENTION_DAYS * 86400,
                    )

                    if status != "ELIGIBLE - dry run only":
                        print("SKIPPED - conditions changed:", name)
                        continue


                    # Remove the completion marker first.
                    # If this fails, the CSV remains untouched.
                    sftp.remove(marker_path)

                    try:
                        sftp.remove(path)
                    except OSError:
                        print(
                            "WARNING: CSV remains without its .done marker. "
                            "Manual review required:",
                            name,
                        )
                        raise

                    print("DELETED:", name)
                    deleted += 1

                except OSError as error:
                    print(f"FAILED: {name} | {error}")

            print("-" * 55)
            print("CSV files deleted:", deleted)


if __name__ == "__main__":
    main()
