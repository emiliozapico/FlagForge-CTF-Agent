from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path


def now() -> str:
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"


class AgentDB:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.init_schema()

    def init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                kind TEXT NOT NULL,
                message TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phase TEXT NOT NULL,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'todo',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                path TEXT,
                note TEXT
            );
            """
        )
        self.conn.commit()

    def log(self, kind: str, message: str) -> None:
        self.conn.execute(
            "INSERT INTO events(ts, kind, message) VALUES (?, ?, ?)",
            (now(), kind, message),
        )
        self.conn.commit()

    def add_task(self, phase: str, title: str, status: str = "todo") -> int:
        ts = now()
        cur = self.conn.execute(
            "INSERT INTO tasks(phase, title, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (phase, title, status, ts, ts),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def set_task_status(self, task_id: int, status: str) -> bool:
        cur = self.conn.execute(
            "UPDATE tasks SET status=?, updated_at=? WHERE id=?",
            (status, now(), task_id),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def list_tasks(self, status: str = "") -> list[dict]:
        sql = "SELECT * FROM tasks"
        params: list[object] = []
        if status:
            sql += " WHERE status=?"
            params.append(status)
        sql += " ORDER BY id ASC"
        return [dict(row) for row in self.conn.execute(sql, params).fetchall()]

    def add_evidence(self, kind: str, title: str, path: str = "", note: str = "") -> int:
        cur = self.conn.execute(
            "INSERT INTO evidence(ts, kind, title, path, note) VALUES (?, ?, ?, ?, ?)",
            (now(), kind, title, path, note),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def list_evidence(self) -> list[dict]:
        return [dict(row) for row in self.conn.execute("SELECT * FROM evidence ORDER BY id DESC").fetchall()]

    def recent_events(self, limit: int = 50) -> list[dict]:
        return [
            dict(row)
            for row in self.conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        ]

    def summary(self) -> dict:
        def scalar(sql: str, params: tuple = ()) -> int:
            row = self.conn.execute(sql, params).fetchone()
            return int(row[0] or 0)

        return {
            "tasks_total": scalar("SELECT COUNT(*) FROM tasks"),
            "tasks_done": scalar("SELECT COUNT(*) FROM tasks WHERE status='done'"),
            "tasks_todo": scalar("SELECT COUNT(*) FROM tasks WHERE status!='done'"),
            "evidence_total": scalar("SELECT COUNT(*) FROM evidence"),
            "events_total": scalar("SELECT COUNT(*) FROM events"),
        }
