from __future__ import annotations

import re
import shutil
from pathlib import Path

from .db import AgentDB
from .workspace import Workspace


INTERESTING = [
    re.compile(r"(?i)\bCVE-\d{4}-\d{4,7}\b"),
    re.compile(r"(?i)\bpassword\b|\bpasswd\b|\bcredential\b|\bsecret\b|\btoken\b"),
    re.compile(r"(?i)\bsuid\b|\bcapability\b|\bsudo\b|\bwritable\b|\bcron\b"),
    re.compile(r"(?i)\balwaysinstallelevated\b|\bunquoted service\b|\bseimpersonate\b"),
]


def import_peas(ws: Workspace, db: AgentDB, source: Path, kind: str) -> Path:
    if not source.exists() or not source.is_file():
        raise SystemExit(f"No existe el archivo: {source}")
    dest = ws.loot / f"{kind}_peas_{source.name}"
    shutil.copyfile(source, dest)
    findings = []
    for line_no, line in enumerate(dest.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        if any(pattern.search(line) for pattern in INTERESTING):
            findings.append(f"- L{line_no}: `{line.strip()[:220]}`")
    out = ws.notes / f"{kind}_peas_findings.md"
    lines = [f"# {kind.upper()} PEAS Findings", "", f"Fuente: `{dest}`", ""]
    lines.extend(findings[:200] if findings else ["Sin lineas destacadas por reglas simples."])
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    db.add_evidence(kind=f"{kind}-peas", title=f"Import {source.name}", path=str(dest), note=str(out))
    db.log("peas", f"Importado {source} como {dest}")
    return out
