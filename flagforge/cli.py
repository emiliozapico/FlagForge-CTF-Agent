from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path

from .creds_store import add_credential, load_creds, render_creds_markdown
from .dashboard import serve_dashboard
from .db import AgentDB
from .findings import find_credentials, find_flags
from .nmap_parser import parse_nmap_text, parse_nmap_xml, service_suggestions
from .peas import import_peas
from .report import render_report
from .runner import has_tool, run_to_file, write_missing_tool
from .service_enum import command_cheatsheet, run_ftp_safe, run_smb_safe, run_web_safe
from .scope import require_authorized_scope
from .workspace import Workspace


DEFAULT_BASE = Path("machines")


def cmd_init(args: argparse.Namespace) -> None:
    require_authorized_scope(args.target, allow_public=args.allow_public)
    name = args.name or args.target.replace("/", "_").replace(":", "_")
    ws = Workspace.create(Path(args.base), name)
    meta = {
        "name": name,
        "target": args.target,
        "platform": args.platform,
        "authorized": bool(args.authorized),
        "allow_public": bool(args.allow_public),
        "created_at": datetime.utcnow().isoformat() + "Z",
    }
    ws.save_meta(meta)
    db = AgentDB(ws.db_path)
    db.log("init", f"Workspace creado para {args.target}")
    for phase, title in [
        ("recon", "Ejecutar reconocimiento inicial"),
        ("analysis", "Analizar servicios abiertos"),
        ("enum", "Enumerar servicios relevantes"),
        ("user", "Obtener y registrar user flag"),
        ("privesc", "Revisar escalada de privilegios"),
        ("root", "Obtener y registrar root/admin flag"),
        ("report", "Generar writeup final"),
    ]:
        db.add_task(phase, title)
    ws.append_note(
        "README.md",
        f"# {name}\n\nTarget: `{args.target}`\nPlatform: `{args.platform}`\n\n"
        "Este workspace es para CTF/laboratorio autorizado.\n",
    )
    print(f"[OK] Workspace creado: {ws.root}")


def _workspace_from_args(args: argparse.Namespace) -> Workspace:
    return Workspace.open(Path(args.workspace))


def cmd_recon(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    meta = ws.load_meta()
    target = meta["target"]
    require_authorized_scope(target, allow_public=meta.get("allow_public", False))
    if not has_tool("nmap"):
        write_missing_tool(ws.scans / "nmap_missing.txt", "nmap", "sudo apt install -y nmap")
        print("[WARN] nmap no encontrado. Se dejo nota en scans/nmap_missing.txt")
        return

    quick = ["nmap", "-Pn", "-T4", "--top-ports", "1000", "-oN", str(ws.scans / "nmap_quick.txt"), target]
    print("[RUN] nmap rapido")
    db.log("recon", "Iniciando nmap rapido")
    run_to_file(quick, ws.scans / "nmap_quick.console.txt", timeout=args.timeout)

    full = [
        "nmap",
        "-Pn",
        "-sV",
        "-sC",
        "-p-",
        "--min-rate",
        "2500",
        "-oA",
        str(ws.scans / "nmap_full"),
        target,
    ]
    print("[RUN] nmap completo con versiones/scripts seguros")
    code = run_to_file(full, ws.scans / "nmap_full.console.txt", timeout=args.timeout)
    db.log("recon", f"Recon terminado codigo={code}")
    print(f"[OK] Recon terminado con codigo {code}. Resultados en {ws.scans}")


def cmd_analyze(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    meta = ws.load_meta()
    services = parse_nmap_xml(ws.scans / "nmap_full.xml")
    if not services:
        services = parse_nmap_text(ws.scans / "nmap_quick.txt")
    lines = ["# Analisis de servicios", ""]
    if not services:
        lines.append("No pude parsear servicios. Ejecuta `flagforge recon` primero.")
    else:
        lines.extend(service_suggestions(services))
    out = ws.notes / "analysis.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    db.log("analysis", f"Analisis generado con {len(services)} servicios")
    if services:
        commands = ws.notes / "commands.md"
        commands.write_text(command_cheatsheet(meta["target"], services), encoding="utf-8")
    print(out.read_text(encoding="utf-8"))
    print(f"[OK] Analisis guardado en {out}")


def cmd_web(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    meta = ws.load_meta()
    services = parse_nmap_xml(ws.scans / "nmap_full.xml")
    web_ports = [s["port"] for s in services if s.get("name") in {"http", "https", "http-proxy"} or s["port"] in {80, 443, 8000, 8080, 8443}]
    if not web_ports:
        web_ports = [80, 443, 8080]
    target = meta["target"]
    lines = ["# Web enumeration plan", ""]
    for port in web_ports:
        scheme = "https" if int(port) in {443, 8443} else "http"
        base_url = f"{scheme}://{target}:{port}" if int(port) not in {80, 443} else f"{scheme}://{target}"
        lines.extend(
            [
                f"## {base_url}",
                "",
                "Comandos sugeridos para Kali:",
                "",
                f"- `curl -k -I {base_url}`",
                f"- `whatweb {base_url}`",
                f"- `feroxbuster -u {base_url} -x php,txt,html,bak -k`",
                f"- `nikto -h {base_url}`",
                "",
            ]
        )
        if args.run_headers and has_tool("curl"):
            output = ws.scans / f"web_headers_{port}.txt"
            run_to_file(["curl", "-k", "-I", base_url], output, timeout=60)
            lines.append(f"Cabeceras guardadas en `{output}`")
    out = ws.notes / "web.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    db.log("web", f"Plan web generado para {len(web_ports)} puertos")
    print(f"[OK] Plan web guardado en {out}")


def _services_for_workspace(ws: Workspace) -> list[dict]:
    services = parse_nmap_xml(ws.scans / "nmap_full.xml")
    if not services:
        services = parse_nmap_text(ws.scans / "nmap_quick.txt")
    return services


def cmd_enum(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    meta = ws.load_meta()
    target = meta["target"]
    require_authorized_scope(target, allow_public=meta.get("allow_public", False))
    services = _services_for_workspace(ws)
    notes = ["# Enumeracion segura", ""]
    selected = set(args.service or ["web", "smb", "ftp"])
    if "web" in selected:
        notes.extend(["## Web", ""])
        notes.extend(run_web_safe(ws, target, services) or ["- Sin resultados web."])
        notes.append("")
    if "smb" in selected:
        notes.extend(["## SMB", ""])
        notes.extend(run_smb_safe(ws, target) or ["- Sin resultados SMB."])
        notes.append("")
    if "ftp" in selected:
        notes.extend(["## FTP", ""])
        notes.extend(run_ftp_safe(ws, target) or ["- Sin resultados FTP."])
        notes.append("")
    out = ws.notes / "enum.md"
    out.write_text("\n".join(notes) + "\n", encoding="utf-8")
    db.log("enum", f"Enumeracion segura ejecutada: {','.join(sorted(selected))}")
    print(f"[OK] Enumeracion guardada en {out}")


def cmd_commands(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    meta = ws.load_meta()
    services = _services_for_workspace(ws)
    out = ws.notes / "commands.md"
    out.write_text(command_cheatsheet(meta["target"], services), encoding="utf-8")
    print(out.read_text(encoding="utf-8"))


def cmd_creds(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    hits = find_credentials(ws.root)
    out = ws.notes / "credentials.md"
    lines = ["# Credenciales e indicadores", "", "## Registradas manualmente", "", render_creds_markdown(ws.root), "", "## Detectadas en archivos", ""]
    if hits:
        for hit in hits[:120]:
            lines.append(f"- `{hit['match']}` en `{hit['file']}:{hit['line']}`")
    else:
        lines.append("Sin credenciales detectadas en el workspace.")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(out.read_text(encoding="utf-8"))


def cmd_cred_add(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    path, added = add_credential(
        ws.root,
        username=args.username,
        password=args.password or "",
        service=args.service or "",
        host=args.host or "",
        note=args.note or "",
    )
    db.log("credential", f"Credencial {'añadida' if added else 'repetida'} para {args.username}/{args.service or ''}")
    print(f"[OK] {'Añadida' if added else 'Ya existia'} en {path}")


def cmd_cred_list(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    creds = load_creds(ws.root)
    if not creds:
        print("Sin credenciales registradas.")
        return
    for index, cred in enumerate(creds, start=1):
        print(
            f"{index}. user={cred.get('username','')} pass={cred.get('password','')} "
            f"service={cred.get('service','')} host={cred.get('host','')} note={cred.get('note','')}"
        )


def cmd_flags(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    hits = find_flags(ws.root)
    out = ws.notes / "flags.md"
    lines = ["# Flags encontradas", ""]
    if hits:
        for hit in hits[:120]:
            lines.append(f"- `{hit['match']}` en `{hit['file']}:{hit['line']}`")
    else:
        lines.append("Sin flags detectadas en el workspace. Copia user.txt/root.txt a loot/ o notas y repite.")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(out.read_text(encoding="utf-8"))


def cmd_privesc(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    lines = [
        "# Privilege Escalation Checklist",
        "",
        "## Linux",
        "",
        "- `id; hostname; uname -a`",
        "- `sudo -l`",
        "- `find / -perm -4000 -type f 2>/dev/null`",
        "- `getcap -r / 2>/dev/null`",
        "- `find / -writable -type d 2>/dev/null | head`",
        "- `cat /etc/crontab; ls -la /etc/cron*`",
        "- Revisar servicios, backups, scripts con permisos debiles y credenciales reutilizadas.",
        "",
        "## Windows",
        "",
        "- `whoami /priv`",
        "- `whoami /groups`",
        "- `systeminfo`",
        "- `net user`",
        "- Revisar servicios modificables, rutas sin comillas, credenciales guardadas y privilegios peligrosos.",
        "",
        "## Uso recomendado",
        "",
        "Guarda salidas interesantes en `loot/` y ejecuta `flagforge report`.",
        "LinPEAS/WinPEAS pueden ayudar, pero revisa siempre el alcance del laboratorio.",
    ]
    out = ws.notes / "privesc.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    db.log("privesc", "Checklist de escalada generado")
    print(f"[OK] Checklist guardada en {out}")


def cmd_report(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    out = render_report(ws)
    db.log("report", f"Reporte generado: {out}")
    print(f"[OK] Reporte generado: {out}")


def cmd_status(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    meta = ws.load_meta()
    services = _services_for_workspace(ws)
    flags = find_flags(ws.root)
    detected_creds = find_credentials(ws.root)
    manual_creds = load_creds(ws.root)
    print(f"Maquina    : {meta.get('name')}")
    print(f"Target     : {meta.get('target')}")
    print(f"Plataforma : {meta.get('platform')}")
    print(f"Servicios  : {len(services)}")
    print(f"Creds      : {len(manual_creds)} manuales, {len(detected_creds)} detectadas")
    print(f"Flags      : {len(flags)}")
    print(f"Tareas     : {db.summary()['tasks_done']}/{db.summary()['tasks_total']} completadas")
    print(f"Evidencias : {db.summary()['evidence_total']}")
    print(f"Report     : {ws.reports / 'report.md'}")


def cmd_resume(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    print("# Reanudar maquina")
    print()
    cmd_status(args)
    print("\n## Proximas tareas")
    pending = [task for task in db.list_tasks() if task["status"] != "done"]
    for task in pending[:10]:
        print(f"- [{task['id']}] {task['phase']}: {task['title']} ({task['status']})")
    if not pending:
        print("- No quedan tareas pendientes registradas.")


def cmd_task_add(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    task_id = db.add_task(args.phase, args.title, status=args.status)
    db.log("task", f"Tarea añadida #{task_id}: {args.title}")
    print(f"[OK] Tarea #{task_id} añadida")


def cmd_task_list(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    for task in db.list_tasks(status=args.status or ""):
        print(f"{task['id']:>3} [{task['status']}] {task['phase']} - {task['title']}")


def cmd_task_done(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    ok = db.set_task_status(args.id, "done")
    db.log("task", f"Tarea #{args.id} marcada como done")
    print("[OK] Tarea completada" if ok else "[WARN] No existe esa tarea")


def cmd_evidence_add(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    evidence_id = db.add_evidence(args.kind, args.title, path=args.path or "", note=args.note or "")
    db.log("evidence", f"Evidencia #{evidence_id}: {args.title}")
    print(f"[OK] Evidencia #{evidence_id} añadida")


def cmd_evidence_list(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    for item in db.list_evidence():
        print(f"{item['id']:>3} {item['kind']} | {item['title']} | {item.get('path') or ''} | {item.get('note') or ''}")


def cmd_peas_import(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    db = AgentDB(ws.db_path)
    out = import_peas(ws, db, Path(args.file), args.type)
    print(f"[OK] PEAS importado. Hallazgos: {out}")


def cmd_dashboard(args: argparse.Namespace) -> None:
    ws = _workspace_from_args(args)
    serve_dashboard(ws, args.host, args.port)


def cmd_tools(_args: argparse.Namespace) -> None:
    tools = {
        "nmap": "sudo apt install -y nmap",
        "curl": "sudo apt install -y curl",
        "whatweb": "sudo apt install -y whatweb",
        "feroxbuster": "sudo apt install -y feroxbuster",
        "gobuster": "sudo apt install -y gobuster",
        "nikto": "sudo apt install -y nikto",
        "smbclient": "sudo apt install -y smbclient",
        "enum4linux-ng": "sudo apt install -y enum4linux-ng",
    }
    for tool, hint in tools.items():
        status = "OK" if has_tool(tool) else f"falta ({hint})"
        print(f"{tool:15} {status}")


def main() -> None:
    parser = argparse.ArgumentParser(description="FlagForge CTF Agent - asistente seguro para HTB/THM/VulnHub")
    sub = parser.add_subparsers(dest="command")

    p_init = sub.add_parser("init", help="Crear workspace de una maquina")
    p_init.add_argument("--target", required=True)
    p_init.add_argument("--name")
    p_init.add_argument("--platform", default="ctf", choices=["htb", "thm", "vulnhub", "local", "ctf"])
    p_init.add_argument("--base", default=str(DEFAULT_BASE))
    p_init.add_argument("--authorized", action="store_true", help="Confirmo que es CTF/lab/autorizado")
    p_init.add_argument("--allow-public", action="store_true", help="Permitir objetivo publico si tienes autorizacion escrita")
    p_init.set_defaults(func=cmd_init)

    def add_ws(p):
        p.add_argument("--workspace", required=True, help="Carpeta de la maquina, ej. machines/box")

    p_recon = sub.add_parser("recon", help="Ejecutar reconocimiento nmap seguro")
    add_ws(p_recon)
    p_recon.add_argument("--timeout", type=int, default=3600)
    p_recon.set_defaults(func=cmd_recon)

    p_analyze = sub.add_parser("analyze", help="Analizar resultados de recon")
    add_ws(p_analyze)
    p_analyze.set_defaults(func=cmd_analyze)

    p_web = sub.add_parser("web", help="Generar plan web y opcionalmente cabeceras")
    add_ws(p_web)
    p_web.add_argument("--run-headers", action="store_true")
    p_web.set_defaults(func=cmd_web)

    p_enum = sub.add_parser("enum", help="Ejecutar enumeracion segura por servicio")
    add_ws(p_enum)
    p_enum.add_argument("--service", action="append", choices=["web", "smb", "ftp"], help="Servicio a enumerar; repetible")
    p_enum.set_defaults(func=cmd_enum)

    p_commands = sub.add_parser("commands", help="Generar comandos preparados por servicio")
    add_ws(p_commands)
    p_commands.set_defaults(func=cmd_commands)

    p_creds = sub.add_parser("creds", help="Buscar credenciales en el workspace")
    add_ws(p_creds)
    p_creds.set_defaults(func=cmd_creds)

    p_cred = sub.add_parser("cred", help="Gestionar credenciales manuales")
    cred_sub = p_cred.add_subparsers(dest="cred_command")
    p_cred_add = cred_sub.add_parser("add", help="Añadir credencial")
    add_ws(p_cred_add)
    p_cred_add.add_argument("--username", required=True)
    p_cred_add.add_argument("--password")
    p_cred_add.add_argument("--service")
    p_cred_add.add_argument("--host")
    p_cred_add.add_argument("--note")
    p_cred_add.set_defaults(func=cmd_cred_add)
    p_cred_list = cred_sub.add_parser("list", help="Listar credenciales")
    add_ws(p_cred_list)
    p_cred_list.set_defaults(func=cmd_cred_list)

    p_flags = sub.add_parser("flags", help="Buscar flags en el workspace")
    add_ws(p_flags)
    p_flags.set_defaults(func=cmd_flags)

    p_privesc = sub.add_parser("privesc", help="Generar checklist user/root")
    add_ws(p_privesc)
    p_privesc.set_defaults(func=cmd_privesc)

    p_report = sub.add_parser("report", help="Generar reporte Markdown")
    add_ws(p_report)
    p_report.set_defaults(func=cmd_report)

    p_status = sub.add_parser("status", help="Resumen del estado de la maquina")
    add_ws(p_status)
    p_status.set_defaults(func=cmd_status)

    p_resume = sub.add_parser("resume", help="Reanudar sesion y ver proximos pasos")
    add_ws(p_resume)
    p_resume.set_defaults(func=cmd_resume)

    p_task = sub.add_parser("task", help="Gestionar tareas de la sesion")
    task_sub = p_task.add_subparsers(dest="task_command")
    p_task_add = task_sub.add_parser("add", help="Añadir tarea")
    add_ws(p_task_add)
    p_task_add.add_argument("--phase", default="manual")
    p_task_add.add_argument("--title", required=True)
    p_task_add.add_argument("--status", default="todo", choices=["todo", "doing", "done", "blocked"])
    p_task_add.set_defaults(func=cmd_task_add)
    p_task_list = task_sub.add_parser("list", help="Listar tareas")
    add_ws(p_task_list)
    p_task_list.add_argument("--status")
    p_task_list.set_defaults(func=cmd_task_list)
    p_task_done = task_sub.add_parser("done", help="Marcar tarea como completada")
    add_ws(p_task_done)
    p_task_done.add_argument("id", type=int)
    p_task_done.set_defaults(func=cmd_task_done)

    p_evidence = sub.add_parser("evidence", help="Gestionar evidencias")
    evidence_sub = p_evidence.add_subparsers(dest="evidence_command")
    p_evidence_add = evidence_sub.add_parser("add", help="Añadir evidencia")
    add_ws(p_evidence_add)
    p_evidence_add.add_argument("--kind", default="note")
    p_evidence_add.add_argument("--title", required=True)
    p_evidence_add.add_argument("--path")
    p_evidence_add.add_argument("--note")
    p_evidence_add.set_defaults(func=cmd_evidence_add)
    p_evidence_list = evidence_sub.add_parser("list", help="Listar evidencias")
    add_ws(p_evidence_list)
    p_evidence_list.set_defaults(func=cmd_evidence_list)

    p_peas = sub.add_parser("peas", help="Importar salida LinPEAS/WinPEAS ya generada")
    peas_sub = p_peas.add_subparsers(dest="peas_command")
    p_peas_import = peas_sub.add_parser("import", help="Importar archivo de salida PEAS")
    add_ws(p_peas_import)
    p_peas_import.add_argument("--file", required=True)
    p_peas_import.add_argument("--type", choices=["linux", "windows"], required=True)
    p_peas_import.set_defaults(func=cmd_peas_import)

    p_dashboard = sub.add_parser("dashboard", help="Dashboard local de la sesion")
    add_ws(p_dashboard)
    p_dashboard.add_argument("--host", default="127.0.0.1")
    p_dashboard.add_argument("--port", type=int, default=8765)
    p_dashboard.set_defaults(func=cmd_dashboard)

    sub.add_parser("tools", help="Comprobar herramientas instaladas en Kali").set_defaults(func=cmd_tools)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return
    if getattr(args, "command", "") == "cred" and not getattr(args, "cred_command", None):
        p_cred.print_help()
        return
    if getattr(args, "command", "") == "task" and not getattr(args, "task_command", None):
        p_task.print_help()
        return
    if getattr(args, "command", "") == "evidence" and not getattr(args, "evidence_command", None):
        p_evidence.print_help()
        return
    if getattr(args, "command", "") == "peas" and not getattr(args, "peas_command", None):
        p_peas.print_help()
        return
    if getattr(args, "command", "") == "init" and not args.authorized:
        raise SystemExit("Añade --authorized para confirmar que es una maquina CTF/lab/autorizada.")
    args.func(args)
