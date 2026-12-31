
import sqlite3
from pathlib import Path

DATABASE_PATH = (
    Path(__file__).resolve().parents[3]
    / "cybernex.db"
)


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                total_ports INTEGER NOT NULL,
                open_ports INTEGER NOT NULL,
                scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                results TEXT NOT NULL
            )
        """)


def save_scan(target, total_ports, open_ports, results):
    import json

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO scan_history
            (target, total_ports, open_ports, results)
            VALUES (?, ?, ?, ?)
            """,
            (
                target,
                total_ports,
                open_ports,
                json.dumps(results)
            )
        )

        return cursor.lastrowid


def get_scan_history():
    import json

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT * FROM scan_history
            ORDER BY id DESC
            """
        ).fetchall()

        history = []

        for row in rows:
            item = dict(row)
            item["results"] = json.loads(item["results"])
            history.append(item)

        return history
