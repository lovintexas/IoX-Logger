"""Persistent IoX configuration change flags."""

import sqlite3
import threading
from pathlib import Path
from contextlib import closing

from iox_logger_program_history import grant_backup_read_access


class ConfigurationFlags:
    CATEGORIES = {
        "programs": 1,
        "devices": 2,
        "scenes": 4,
        "folders": 8,
        "variables": 16,
        "system": 32,
        "network": 64,
        "notifications": 128,
    }

    def __init__(self, directory):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / "configuration_flags.sqlite3"
        self.lock = threading.RLock()

        with self.lock, closing(self.connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS config_flags (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    flags INTEGER NOT NULL DEFAULT 0,
                    network_signature TEXT
                )
            """)
            db.execute("""
                INSERT OR IGNORE INTO config_flags
                (id, flags, network_signature)
                VALUES (1, 0, NULL)
            """)

        self.path.chmod(0o600)
        grant_backup_read_access(self.path)

    def connect(self):
        return sqlite3.connect(str(self.path), timeout=10)

    def value(self):
        with self.lock, closing(self.connect()) as db:
            return db.execute(
                "SELECT flags FROM config_flags WHERE id = 1"
            ).fetchone()[0]

    def states(self):
        flags = self.value()
        result = {
            name: bool(flags & bit)
            for name, bit in self.CATEGORIES.items()
        }
        result["global"] = bool(flags)
        return result

    def mark(self, category):
        bit = self.CATEGORIES[category]

        with self.lock, closing(self.connect()) as db, db:
            flags = db.execute(
                "SELECT flags FROM config_flags WHERE id = 1"
            ).fetchone()[0]

            updated = flags | bit

            if updated == flags:
                return False

            db.execute(
                "UPDATE config_flags SET flags = ? WHERE id = 1",
                (updated,),
            )

            return True

    def observe_network(self, signature):
        if not isinstance(signature, str) or not signature.strip():
            raise ValueError("Invalid network configuration signature")

        signature = signature.strip()

        with self.lock, closing(self.connect()) as db, db:
            flags, previous = db.execute(
                "SELECT flags, network_signature "
                "FROM config_flags WHERE id = 1"
            ).fetchone()

            if signature == previous:
                return False

            changed = previous is not None

            if changed:
                flags |= self.CATEGORIES["network"]

            db.execute(
                "UPDATE config_flags "
                "SET flags = ?, network_signature = ? WHERE id = 1",
                (flags, signature),
            )

            return changed

    def reset(self):
        with self.lock, closing(self.connect()) as db, db:
            db.execute(
                "UPDATE config_flags SET flags = 0 WHERE id = 1"
            )
        return 0
