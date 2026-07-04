from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


def has_tool(name: str) -> bool:
    return shutil.which(name) is not None


def run_to_file(command: list[str], output: Path, timeout: int = 1800) -> int:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", errors="replace") as handle:
        handle.write("$ " + " ".join(command) + "\n\n")
        try:
            proc = subprocess.run(
                command,
                stdout=handle,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=timeout,
                check=False,
            )
            return int(proc.returncode)
        except subprocess.TimeoutExpired:
            handle.write(f"\n[TIMEOUT] Superado limite de {timeout}s\n")
            return 124


def write_missing_tool(path: Path, tool: str, install_hint: str) -> None:
    path.write_text(
        f"No se encontro la herramienta: {tool}\nInstalacion sugerida en Kali: {install_hint}\n",
        encoding="utf-8",
    )
