"""Persistent IoX program configuration save counter."""

import sqlite3
import threading
from pathlib import Path
from contextlib import closing

from iox_logger_program_history import grant_backup_read_access


class ProgramSaveCount:
    def __init__(self, directory):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / "program_save_count.sqlite3"
        self.lock = threading.RLock()

        with self.lock, closing(self.connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS save_counter (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    count INTEGER NOT NULL DEFAULT 0,
                    signature TEXT
                )
            """)
            db.execute("""
                INSERT OR IGNORE INTO save_counter
                (id, count, signature) VALUES (1, 0, NULL)
            """)

        self.path.chmod(0o600)
        grant_backup_read_access(self.path)

    def connect(self):
        return sqlite3.connect(str(self.path), timeout=10)

    def value(self):
        with self.lock, closing(self.connect()) as db:
            return db.execute(
                "SELECT count FROM save_counter WHERE id = 1"
            ).fetchone()[0]

    def observe(self, signature, baseline=False):
        if not isinstance(signature, str) or not signature.strip():
            raise ValueError("Invalid program configuration signature")

        signature = signature.strip()

        with self.lock, closing(self.connect()) as db, db:
            count, previous = db.execute(
                "SELECT count, signature FROM save_counter WHERE id = 1"
            ).fetchone()

            if signature == previous:
                return count, False

            increment = not baseline

            if increment:
                count += 1

            db.execute(
                "UPDATE save_counter SET count = ?, signature = ? WHERE id = 1",
                (count, signature),
            )

            return count, increment

    def reset(self):
        with self.lock, closing(self.connect()) as db, db:
            db.execute(
                "UPDATE save_counter SET count = 0 WHERE id = 1"
            )
        return 0
