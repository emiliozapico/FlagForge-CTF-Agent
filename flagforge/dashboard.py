from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .creds_store import load_creds
from .db import AgentDB
from .findings import find_flags
from .nmap_parser import parse_nmap_xml
from .workspace import Workspace


HTML = """<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FlagForge Dashboard</title>
<style>
body{margin:0;background:#0b0f14;color:#e6edf3;font-family:Segoe UI,Arial,sans-serif}header{padding:18px 24px;background:#111827;border-bottom:1px solid #243244}main{padding:22px;max-width:1200px;margin:auto}.grid{display:grid;grid-template-columns:repeat(5,1fr);gap:12px}.card{background:#111827;border:1px solid #243244;border-radius:8px;padding:14px}.label{color:#8b949e;font-size:12px;text-transform:uppercase}.value{font-size:26px;font-weight:700;margin-top:6px}table{width:100%;border-collapse:collapse;margin-top:12px}td,th{border-bottom:1px solid #243244;padding:9px;text-align:left;vertical-align:top}th{color:#8b949e}.ok{color:#3fb950}.warn{color:#d29922}.bad{color:#f85149}code{color:#58a6ff}.muted{color:#8b949e}@media(max-width:900px){.grid{grid-template-columns:1fr 1fr}}
</style></head><body><header><h2>FlagForge CTF Agent</h2><div class="muted" id="target"></div></header><main>
<div class="grid"><div class="card"><div class="label">Servicios</div><div class="value" id="services">0</div></div><div class="card"><div class="label">Credenciales</div><div class="value" id="creds">0</div></div><div class="card"><div class="label">Flags</div><div class="value" id="flags">0</div></div><div class="card"><div class="label">Tareas</div><div class="value" id="tasks">0</div></div><div class="card"><div class="label">Evidencias</div><div class="value" id="evidence">0</div></div></div>
<section class="card" style="margin-top:16px"><h3>Tareas</h3><table><thead><tr><th>ID</th><th>Fase</th><th>Tarea</th><th>Estado</th></tr></thead><tbody id="tasksTable"></tbody></table></section>
<section class="card" style="margin-top:16px"><h3>Evidencias</h3><table><thead><tr><th>ID</th><th>Tipo</th><th>Titulo</th><th>Ruta</th><th>Nota</th></tr></thead><tbody id="evidenceTable"></tbody></table></section>
<section class="card" style="margin-top:16px"><h3>Eventos recientes</h3><table><thead><tr><th>Hora</th><th>Tipo</th><th>Mensaje</th></tr></thead><tbody id="eventsTable"></tbody></table></section>
</main><script>
function esc(s){return (s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function load(){const r=await fetch('/api/state');const d=await r.json();document.getElementById('target').textContent=d.meta.name+' · '+d.meta.target;document.getElementById('services').textContent=d.services.length;document.getElementById('creds').textContent=d.creds.length;document.getElementById('flags').textContent=d.flags.length;document.getElementById('tasks').textContent=d.db.tasks_total;document.getElementById('evidence').textContent=d.db.evidence_total;
document.getElementById('tasksTable').innerHTML=d.tasks.map(t=>`<tr><td>${t.id}</td><td>${esc(t.phase)}</td><td>${esc(t.title)}</td><td>${esc(t.status)}</td></tr>`).join('');
document.getElementById('evidenceTable').innerHTML=d.evidence.map(e=>`<tr><td>${e.id}</td><td>${esc(e.kind)}</td><td>${esc(e.title)}</td><td><code>${esc(e.path)}</code></td><td>${esc(e.note)}</td></tr>`).join('');
document.getElementById('eventsTable').innerHTML=d.events.map(e=>`<tr><td>${esc(e.ts)}</td><td>${esc(e.kind)}</td><td>${esc(e.message)}</td></tr>`).join('');}
load();setInterval(load,5000);
</script></body></html>"""


def serve_dashboard(ws: Workspace, host: str, port: int) -> None:
    db = AgentDB(ws.db_path)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/api/state":
                self._json(state_payload(ws, db))
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML.encode("utf-8"))

        def _json(self, payload):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    print(f"[DASHBOARD] http://{host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()


def state_payload(ws: Workspace, db: AgentDB) -> dict:
    return {
        "meta": ws.load_meta(),
        "services": parse_nmap_xml(ws.scans / "nmap_full.xml"),
        "creds": load_creds(ws.root),
        "flags": find_flags(ws.root),
        "db": db.summary(),
        "tasks": db.list_tasks(),
        "evidence": db.list_evidence(),
        "events": db.recent_events(),
    }
