from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

LAB_SUFFIXES = (".local", ".test", ".lab", ".htb", ".thm", ".tryhackme")
LAB_NAMES = {"localhost", "host.docker.internal"}


def host_from_target(target: str) -> str:
    value = target.strip()
    if "://" in value:
        parsed = urlparse(value)
        value = parsed.hostname or value
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if value.count(":") == 1 and re.match(r"^[^/]+:\d+$", value):
        value = value.rsplit(":", 1)[0]
    return value.lower().strip()


def is_lab_target(target: str) -> bool:
    host = host_from_target(target)
    if not host:
        return False
    if host in LAB_NAMES or host.endswith(LAB_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in network for network in PRIVATE_RANGES)


def require_authorized_scope(target: str, allow_public: bool = False) -> None:
    if is_lab_target(target) or allow_public:
        return
    raise SystemExit(
        "Objetivo fuera de alcance seguro. Usa IP privada/lab/HTB/THM o repite con "
        "--allow-public solo si tienes autorizacion escrita."
    )
