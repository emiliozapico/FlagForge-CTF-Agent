from __future__ import annotations

from pathlib import Path

from .runner import has_tool, run_to_file, write_missing_tool
from .workspace import Workspace


def web_targets(target: str, services: list[dict]) -> list[tuple[int, str]]:
    ports = [s["port"] for s in services if s.get("name") in {"http", "https", "http-proxy"} or s["port"] in {80, 443, 8000, 8080, 8443}]
    if not ports:
        ports = [80, 443, 8080]
    out = []
    for port in sorted(set(int(p) for p in ports)):
        scheme = "https" if port in {443, 8443} else "http"
        url = f"{scheme}://{target}:{port}" if port not in {80, 443} else f"{scheme}://{target}"
        out.append((port, url))
    return out


def run_web_safe(ws: Workspace, target: str, services: list[dict]) -> list[str]:
    notes: list[str] = []
    for port, url in web_targets(target, services):
        if has_tool("curl"):
            output = ws.scans / f"web_headers_{port}.txt"
            run_to_file(["curl", "-k", "-I", url], output, timeout=60)
            notes.append(f"- Cabeceras {url}: `{output}`")
            robots = ws.scans / f"web_robots_{port}.txt"
            run_to_file(["curl", "-k", "-L", f"{url}/robots.txt"], robots, timeout=60)
            notes.append(f"- Robots {url}: `{robots}`")
        else:
            write_missing_tool(ws.scans / "curl_missing.txt", "curl", "sudo apt install -y curl")
        if has_tool("whatweb"):
            output = ws.scans / f"whatweb_{port}.txt"
            run_to_file(["whatweb", url], output, timeout=120)
            notes.append(f"- WhatWeb {url}: `{output}`")
    return notes


def run_smb_safe(ws: Workspace, target: str) -> list[str]:
    notes: list[str] = []
    if has_tool("smbclient"):
        output = ws.scans / "smbclient_list.txt"
        run_to_file(["smbclient", "-L", f"//{target}/", "-N"], output, timeout=180)
        notes.append(f"- SMB shares anonimas: `{output}`")
    else:
        write_missing_tool(ws.scans / "smbclient_missing.txt", "smbclient", "sudo apt install -y smbclient")
    if has_tool("enum4linux-ng"):
        output = ws.scans / "enum4linux-ng.txt"
        run_to_file(["enum4linux-ng", "-A", target], output, timeout=300)
        notes.append(f"- enum4linux-ng: `{output}`")
    return notes


def run_ftp_safe(ws: Workspace, target: str) -> list[str]:
    notes: list[str] = []
    if has_tool("curl"):
        output = ws.scans / "ftp_anon_listing.txt"
        run_to_file(["curl", "--connect-timeout", "10", f"ftp://anonymous:anonymous@{target}/"], output, timeout=120)
        notes.append(f"- FTP anonymous check/listing: `{output}`")
    return notes


def command_cheatsheet(target: str, services: list[dict]) -> str:
    lines = ["# Comandos preparados por servicio", ""]
    for svc in services:
        port = int(svc["port"])
        name = svc.get("name", "")
        lines.append(f"## {port}/tcp {name}")
        if name in {"http", "https", "http-proxy"} or port in {80, 443, 8000, 8080, 8443}:
            scheme = "https" if port in {443, 8443} else "http"
            url = f"{scheme}://{target}:{port}" if port not in {80, 443} else f"{scheme}://{target}"
            lines.extend(
                [
                    f"- `curl -k -I {url}`",
                    f"- `whatweb {url}`",
                    f"- `feroxbuster -u {url} -x php,txt,html,bak -k`",
                    f"- `nikto -h {url}`",
                ]
            )
        elif port in {445, 139} or name in {"microsoft-ds", "netbios-ssn"}:
            lines.extend(
                [
                    f"- `smbclient -L //{target}/ -N`",
                    f"- `enum4linux-ng -A {target}`",
                    f"- `smbmap -H {target}`",
                ]
            )
        elif port == 21 or name == "ftp":
            lines.extend(
                [
                    f"- `curl ftp://anonymous:anonymous@{target}/`",
                    f"- `nmap -Pn -p21 --script ftp-anon,ftp-syst {target}`",
                ]
            )
        elif port == 22 or name == "ssh":
            lines.extend(
                [
                    f"- `ssh -o PreferredAuthentications=publickey,password usuario@{target}`",
                    "- Probar solo credenciales encontradas en el laboratorio; no fuerza bruta por defecto.",
                ]
            )
        else:
            lines.append("- Revisar banner/version y buscar documentacion/CVE solo en contexto CTF.")
        lines.append("")
    return "\n".join(lines)
