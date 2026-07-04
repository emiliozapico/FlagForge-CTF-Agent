from __future__ import annotations

import re
from pathlib import Path


FLAG_PATTERNS = [
    re.compile(r"HTB\{[^}]{4,120}\}", re.IGNORECASE),
    re.compile(r"THM\{[^}]{4,120}\}", re.IGNORECASE),
    re.compile(r"flag\{[^}]{4,120}\}", re.IGNORECASE),
    re.compile(r"[a-f0-9]{32}", re.IGNORECASE),
]

CRED_PATTERNS = [
    re.compile(r"(?i)\b(user(name)?|login)\s*[:=]\s*['\"]?([a-z0-9_.@-]{2,80})"),
    re.compile(r"(?i)\b(pass(word)?|pwd)\s*[:=]\s*['\"]?([^'\"\s]{3,120})"),
    re.compile(r"(?i)\b(api[_-]?key|token|secret)\s*[:=]\s*['\"]?([^'\"\s]{8,160})"),
]


def scan_text_files(root: Path, patterns: list[re.Pattern]) -> list[dict]:
    hits: list[dict] = []
    for path in root.rglob("*"):
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            for pattern in patterns:
                for match in pattern.finditer(line):
                    hits.append(
                        {
                            "file": str(path),
                            "line": line_no,
                            "match": match.group(0)[:200],
                        }
                    )
    return hits


def find_flags(root: Path) -> list[dict]:
    return scan_text_files(root, FLAG_PATTERNS)


def find_credentials(root: Path) -> list[dict]:
    return scan_text_files(root, CRED_PATTERNS)
