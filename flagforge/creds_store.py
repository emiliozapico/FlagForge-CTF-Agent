from __future__ import annotations

import json
from pathlib import Path


def creds_path(workspace_root: Path) -> Path:
    return workspace_root / "loot" / "credentials.json"


def load_creds(workspace_root: Path) -> list[dict]:
    path = creds_path(workspace_root)
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else []


def save_creds(workspace_root: Path, creds: list[dict]) -> Path:
    path = creds_path(workspace_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(creds, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def add_credential(
    workspace_root: Path,
    username: str,
    password: str = "",
    service: str = "",
    host: str = "",
    note: str = "",
) -> tuple[Path, bool]:
    creds = load_creds(workspace_root)
    item = {
        "username": username,
        "password": password,
        "service": service,
        "host": host,
        "note": note,
    }
    if item in creds:
        return save_creds(workspace_root, creds), False
    creds.append(item)
    return save_creds(workspace_root, creds), True


def render_creds_markdown(workspace_root: Path) -> str:
    creds = load_creds(workspace_root)
    if not creds:
        return "- Sin credenciales registradas manualmente."
    lines = []
    for cred in creds:
        lines.append(
            "- "
            f"usuario=`{cred.get('username','')}` "
            f"password=`{cred.get('password','')}` "
            f"servicio=`{cred.get('service','')}` "
            f"host=`{cred.get('host','')}` "
            f"nota={cred.get('note','')}"
        )
    return "\n".join(lines)
