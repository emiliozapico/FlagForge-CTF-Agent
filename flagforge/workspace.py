from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path


SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9_.-]+")


@dataclass
class Workspace:
    root: Path
    meta_path: Path
    scans: Path
    notes: Path
    loot: Path
    reports: Path
    db_path: Path

    @classmethod
    def create(cls, base: Path, name: str) -> "Workspace":
        safe = SAFE_NAME_RE.sub("_", name.strip()).strip("_") or "target"
        root = base / safe
        ws = cls(
            root=root,
            meta_path=root / "target.json",
            scans=root / "scans",
            notes=root / "notes",
            loot=root / "loot",
            reports=root / "reports",
            db_path=root / "flagforge.sqlite3",
        )
        for folder in (ws.scans, ws.notes, ws.loot, ws.reports):
            folder.mkdir(parents=True, exist_ok=True)
        return ws

    @classmethod
    def open(cls, root: Path) -> "Workspace":
        return cls(
            root=root,
            meta_path=root / "target.json",
            scans=root / "scans",
            notes=root / "notes",
            loot=root / "loot",
            reports=root / "reports",
            db_path=root / "flagforge.sqlite3",
        )

    def save_meta(self, data: dict) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.meta_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    def load_meta(self) -> dict:
        if not self.meta_path.exists():
            raise SystemExit(f"No encuentro target.json en {self.root}. Ejecuta primero init.")
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def append_note(self, filename: str, text: str) -> Path:
        path = self.notes / filename
        with path.open("a", encoding="utf-8") as handle:
            handle.write(text.rstrip() + "\n")
        return path
