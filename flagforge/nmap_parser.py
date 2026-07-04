from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path


SERVICE_HINTS = {
    21: ["Probar acceso anonimo FTP", "Descargar listados permitidos y buscar credenciales en archivos"],
    22: ["Registrar version SSH", "Probar credenciales solo si fueron encontradas en la maquina/lab"],
    80: ["Ejecutar enumeracion web", "Revisar tecnologias, rutas ocultas, robots.txt y cabeceras"],
    443: ["Ejecutar enumeracion web HTTPS", "Revisar certificado y virtual hosts"],
    445: ["Enumerar SMB shares", "Probar smbclient -L si esta en entorno autorizado"],
    139: ["Enumerar NetBIOS/SMB"],
    3306: ["Registrar MySQL expuesto", "Probar credenciales encontradas, no fuerza bruta por defecto"],
    5432: ["Registrar PostgreSQL expuesto", "Probar credenciales encontradas, no fuerza bruta por defecto"],
    6379: ["Revisar Redis en laboratorio", "No escribir claves sin confirmacion"],
    8080: ["Enumeracion web en puerto alternativo"],
    8000: ["Enumeracion web en puerto alternativo"],
    8443: ["Enumeracion HTTPS en puerto alternativo"],
}


def parse_nmap_xml(path: Path) -> list[dict]:
    if not path.exists():
        return []
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return []
    services: list[dict] = []
    for port in tree.findall(".//port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        port_id = int(port.get("portid", "0"))
        services.append(
            {
                "port": port_id,
                "protocol": port.get("protocol", "tcp"),
                "name": service.get("name", "unknown") if service is not None else "unknown",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
            }
        )
    return services


def parse_nmap_text(path: Path) -> list[dict]:
    if not path.exists():
        return []
    services = []
    pattern = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$")
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        services.append(
            {
                "port": int(match.group(1)),
                "protocol": match.group(2),
                "name": match.group(3),
                "product": match.group(4) or "",
                "version": "",
            }
        )
    return services


def service_suggestions(services: list[dict]) -> list[str]:
    suggestions: list[str] = []
    for svc in services:
        port = int(svc["port"])
        name = svc.get("name", "")
        suggestions.append(
            f"- {port}/{svc.get('protocol','tcp')} {name} {svc.get('product','')} {svc.get('version','')}".strip()
        )
        for hint in SERVICE_HINTS.get(port, []):
            suggestions.append(f"  - {hint}")
        if name in {"http", "https", "http-proxy"}:
            suggestions.append("  - Ejecuta: flagforge web")
        if name in {"microsoft-ds", "netbios-ssn", "smb"}:
            suggestions.append("  - Revisar SMB con enum4linux-ng/smbclient si estan instalados")
    return suggestions
