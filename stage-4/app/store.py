"""Durable storage: the log of what the service has accepted, one record per entry."""
import json
import os
import sqlite3


class Store:
    """An append-only log in SQLite. Every write is committed to disk before it returns."""

    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS log "
                        "(seq INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL)")

    def load(self) -> list:
        """Every record, oldest first."""
        return [json.loads(text) for (text,) in
                self.db.execute("SELECT data FROM log ORDER BY seq")]

    def append(self, record: dict) -> None:
        """Add a record."""
        self.db.execute("INSERT INTO log (data) VALUES (?)", (json.dumps(record),))

    def replace(self, records: list) -> None:
        """Make `records` the whole log, all or nothing."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("DELETE FROM log")
            self.db.executemany("INSERT INTO log (data) VALUES (?)",
                                [(json.dumps(record),) for record in records])
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
