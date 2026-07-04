from __future__ import annotations

from pathlib import Path

from .creds_store import render_creds_markdown
from .db import AgentDB
from .findings import find_credentials, find_flags
from .nmap_parser import parse_nmap_xml, service_suggestions
from .service_enum import command_cheatsheet
from .workspace import Workspace


def render_report(ws: Workspace) -> Path:
    meta = ws.load_meta()
    services = parse_nmap_xml(ws.scans / "nmap_full.xml")
    db = AgentDB(ws.db_path)
    flags = find_flags(ws.root)
    creds = find_credentials(ws.root)
    lines = [
        f"# FlagForge Report - {meta.get('name', 'target')}",
        "",
        f"- Target: `{meta.get('target')}`",
        f"- Platform: `{meta.get('platform', 'ctf')}`",
        f"- Authorized: `{meta.get('authorized')}`",
        "",
        "## Servicios abiertos",
        "",
    ]
    if services:
        lines.extend(service_suggestions(services))
    else:
        lines.append("No hay servicios parseados. Ejecuta `flagforge recon` y `flagforge analyze`.")
    if services:
        lines.extend(["", "## Comandos preparados", "", command_cheatsheet(meta.get("target", ""), services)])
    lines.extend(["", "## Credenciales registradas", "", render_creds_markdown(ws.root), "", "## Credenciales detectadas", ""])
    if creds:
        for hit in creds[:80]:
            lines.append(f"- `{hit['match']}` en `{hit['file']}:{hit['line']}`")
    else:
        lines.append("- Sin credenciales detectadas en el workspace.")
    lines.extend(["", "## Flags detectadas", ""])
    if flags:
        for hit in flags[:80]:
            lines.append(f"- `{hit['match']}` en `{hit['file']}:{hit['line']}`")
    else:
        lines.append("- Sin flags detectadas en el workspace.")
    lines.extend(["", "## Tareas de la sesion", ""])
    tasks = db.list_tasks()
    if tasks:
        for task in tasks:
            mark = "x" if task["status"] == "done" else " "
            lines.append(f"- [{mark}] #{task['id']} `{task['phase']}` {task['title']} ({task['status']})")
    else:
        lines.append("- Sin tareas registradas.")
    lines.extend(["", "## Evidencias", ""])
    evidence = db.list_evidence()
    if evidence:
        for item in evidence:
            lines.append(f"- `{item['kind']}` {item['title']} | `{item.get('path') or ''}` | {item.get('note') or ''}")
    else:
        lines.append("- Sin evidencias registradas.")
    lines.extend(
        [
            "",
            "## Checklist user",
            "",
            "- [ ] Enumerar servicios principales.",
            "- [ ] Revisar web/SMB/FTP/SSH segun puertos abiertos.",
            "- [ ] Registrar credenciales y reutilizacion permitida en laboratorio.",
            "- [ ] Obtener shell o acceso de usuario dentro del alcance CTF.",
            "- [ ] Guardar `user.txt` en `loot/` o notas.",
            "",
            "## Checklist root/admin",
            "",
            "- [ ] `sudo -l` si tienes credenciales.",
            "- [ ] SUID/SGID sospechosos.",
            "- [ ] Capabilities.",
            "- [ ] Cron/systemd timers.",
            "- [ ] Permisos de escritura en scripts/servicios.",
            "- [ ] Versiones de kernel/software y rutas de exploit CTF conocidas.",
            "- [ ] Guardar `root.txt` o `administrator.txt` en `loot/` o notas.",
        ]
    )
    out = ws.reports / "report.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out
