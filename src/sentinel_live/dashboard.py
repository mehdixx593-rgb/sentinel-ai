from __future__ import annotations

import ipaddress
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import urlparse

from .store import Store
from .addressing import is_loopback_ip


_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'">
<title>SENTINEL AI · Local Security Monitor</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#121a2d;--line:#26334b;--muted:#9aabc4;--text:#edf3ff;--blue:#70a6ff;--green:#5bd5a0;--amber:#f0bd62;--red:#ff7777}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}header{padding:22px 26px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap}h1{margin:0;font-size:22px}h2{font-size:16px;margin:0 0 12px}.sub,.muted{color:var(--muted)}.status{font-size:12px;border:1px solid var(--line);padding:5px 9px;border-radius:999px}.wrap{max-width:1500px;margin:auto;padding:22px}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:16px}.metric{font-size:26px;font-weight:700;margin-top:5px}.label{color:var(--muted);font-size:12px}.panel{margin-top:14px;overflow:hidden}.scroll{overflow:auto}table{width:100%;border-collapse:collapse;min-width:720px}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top;font-size:12px}th{color:var(--muted);font-weight:600}button{background:#203455;border:1px solid #38547b;color:#edf3ff;border-radius:7px;padding:6px 9px;cursor:pointer;font-size:12px}button:hover{background:#2b4770}.danger{border-color:#82474b;background:#48252b}.ok{color:var(--green)}.warn{color:var(--amber)}.bad{color:var(--red)}.pill{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:2px 7px;font-size:11px}.two{display:grid;grid-template-columns:1.3fr 1fr;gap:14px}.empty{padding:18px;color:var(--muted);text-align:center}.small{font-size:11px;color:var(--muted)}.bar{height:7px;background:#27344a;border-radius:99px;overflow:hidden}.bar>i{display:block;height:100%;background:var(--blue)}@media(max-width:900px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.two{grid-template-columns:1fr}}@media(max-width:520px){.grid{grid-template-columns:1fr}.wrap{padding:12px}header{padding:16px}}
</style></head><body>
<header><div><h1>◈ SENTINEL AI</h1><div class="sub">Live network & behavioral monitor · localhost traffic excluded</div></div><div class="status" id="liveStatus">CONNECTING…</div></header>
<main class="wrap">
<div class="grid">
 <div class="card"><div class="label">Active sockets</div><div class="metric" id="active">—</div></div>
 <div class="card"><div class="label">Security events</div><div class="metric" id="eventsCount">—</div></div>
 <div class="card"><div class="label">Approved baseline windows</div><div class="metric" id="approved">—</div></div>
 <div class="card"><div class="label">Unreviewed windows</div><div class="metric" id="unreviewed">—</div></div>
 <div class="card"><div class="label">CPU usage</div><div class="metric" id="cpu">—</div></div>
 <div class="card"><div class="label">RAM usage</div><div class="metric" id="ram">—</div></div>
</div>
<section class="panel"><h2>Monitoring & ML status</h2><div id="monitorInfo" class="sub">Loading…</div><div class="small" id="mlWarning" style="margin-top:8px"></div></section>
<div class="two">
<section class="panel"><h2>Active network connections</h2><div class="scroll"><table><thead><tr><th>Process</th><th>Destination</th><th>Protocol / state</th><th>Direction</th><th>Trust</th><th>Action</th></tr></thead><tbody id="connections"></tbody></table></div></section>
<section class="panel"><h2>Recent security events</h2><div class="scroll"><table><thead><tr><th>Time</th><th>Severity</th><th>Event</th><th>Evidence summary</th></tr></thead><tbody id="events"></tbody></table></div></section>
</div>
<section class="panel"><h2>Behavior windows · review before training</h2><p class="small">Only windows you explicitly approve are eligible for normal-baseline training. Reject anything suspicious or uncertain. Approval does not automatically create permanent destination trust.</p><div class="scroll"><table><thead><tr><th>Time</th><th>Application</th><th>Connections</th><th>Destinations</th><th>Ports</th><th>ML state</th><th>Review</th></tr></thead><tbody id="features"></tbody></table></div></section>
<section class="panel"><h2>Safety and telemetry limits</h2><div class="small">Loopback sockets (127.0.0.0/8, ::1, and IPv4-mapped IPv6 loopback) are excluded from active connections, destination history, behavioral features, model training, trust decisions, and event counts. Private LAN addresses are not localhost and remain visible. This release polls Linux socket metadata. It does not capture packet payloads, per-flow byte counts, DNS query names, TLS contents, or connections shorter than the polling interval. Process attribution may be partial without a separate privileged sensor. Unknown means unknown, not malicious. No connections are blocked and no processes are terminated.</div></section>
</main>
<script>
const TOKEN = "__TOKEN__";
const $ = id => document.getElementById(id);
const esc = v => String(v ?? "—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
async function api(path,opts={}){const r=await fetch(path,{...opts,headers:{...(opts.headers||{}),'X-Sentinel-Token':TOKEN,'Content-Type':'application/json'}});if(!r.ok)throw new Error(await r.text());return r.json()}
async function review(id,decision){try{await api('/api/review',{method:'POST',body:JSON.stringify({id,decision})});refresh()}catch(e){alert(e.message)}}
async function trust(ip,app,decision){try{await api('/api/trust',{method:'POST',body:JSON.stringify({ip,process_name:app,decision})});refresh()}catch(e){alert(e.message)}}
document.addEventListener('click',ev=>{const b=ev.target.closest('button[data-action]');if(!b)return;const a=b.dataset.action;if(a==='trust')trust(b.dataset.ip,b.dataset.app,'approve');if(a==='revoke')trust(b.dataset.ip,b.dataset.app,'revoke');if(a==='approve'||a==='reject')review(Number(b.dataset.id),a)});
function time(v){return v?new Date(v).toLocaleTimeString():''}
async function refresh(){try{
 const [s,cs,es,fs]=await Promise.all([api('/api/status'),api('/api/connections'),api('/api/events'),api('/api/features')]);
 $('liveStatus').textContent=s.running?'● LIVE':'● STOPPED';$('liveStatus').className='status '+(s.running?'ok':'bad');
 $('active').textContent=s.counts.active_connections;$('eventsCount').textContent=s.counts.events;$('approved').textContent=s.counts.approved_windows;$('unreviewed').textContent=s.counts.unreviewed_windows;$('cpu').textContent=Number(s.cpu_percent||0).toFixed(1)+'%';$('ram').textContent=Number(s.memory_percent||0).toFixed(1)+'%';
 $('monitorInfo').innerHTML=`Collector: <b>${esc(s.visibility)}</b> · PID attribution coverage: <b>${Math.round((s.pid_coverage||0)*100)}%</b> · Loopback excluded: <b>${s.loopback_excluded?'YES':'NO'}</b> · Last poll: <b>${esc(time(s.last_poll))}</b> · Poll interval: <b>${esc(s.poll_seconds)}s</b> · Model: <b>${s.model_active?'ACTIVE':'NOT TRAINED'}</b> · Model version: <b>${esc(s.model_version)}</b>`;
 $('mlWarning').textContent=s.model_warning||s.last_error||'';
 $('connections').innerHTML=cs.length?cs.map(x=>`<tr><td>${esc(x.process_name)}<br><span class="small">PID ${esc(x.pid)}</span></td><td>${esc(x.remote_ip||'(listening/local)')}:${esc(x.remote_port||'')}</td><td>${esc(x.protocol)} / ${esc(x.status)}</td><td>${esc(x.direction)}</td><td>${esc(x.trust_state)}</td><td>${x.remote_ip&&x.trust_state!=='TRUSTED'?`<button data-action="trust" data-ip="${esc(x.remote_ip)}" data-app="${esc(x.process_name)}">Trust 30d</button>`:''}${x.remote_ip&&x.trust_state==='TRUSTED'?`<button class="danger" data-action="revoke" data-ip="${esc(x.remote_ip)}" data-app="${esc(x.process_name)}">Revoke</button>`:''}</td></tr>`).join(''):'<tr><td colspan="6" class="empty">No visible sockets right now.</td></tr>';
 $('events').innerHTML=es.length?es.slice(0,35).map(x=>`<tr><td>${esc(time(x.ts))}</td><td class="${x.severity==='HIGH'||x.severity==='CRITICAL'?'bad':x.severity==='MEDIUM'?'warn':'muted'}">${esc(x.severity)}</td><td>${esc(x.title)}</td><td>${esc(x.summary)}</td></tr>`).join(''):'<tr><td colspan="4" class="empty">No events.</td></tr>';
 $('features').innerHTML=fs.length?fs.map(x=>`<tr><td>${esc(time(x.ts))}</td><td>${esc(x.application)}</td><td>${esc(x.features.connection_count)}</td><td>${esc(x.features.unique_destinations)}</td><td>${esc(x.features.unique_destination_ports)}</td><td>${esc(x.classification)}</td><td>${x.review_status==='UNREVIEWED'?`<button data-action="approve" data-id="${x.id}">Approve normal</button> <button class="danger" data-action="reject" data-id="${x.id}">Reject</button>`:esc(x.review_status)}</td></tr>`).join(''):'<tr><td colspan="7" class="empty">Waiting for feature windows.</td></tr>';
 }catch(e){$('liveStatus').textContent='● API ERROR';$('monitorInfo').textContent=e.message}}
refresh();setInterval(refresh,3000);
</script></body></html>'''


class DashboardServer:
    def __init__(self, store: Store, monitor_state: Callable[[], dict[str, Any]], host: str = "127.0.0.1", port: int = 8765):
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("SENTINEL dashboard must bind to localhost")
        self.store = store
        self.monitor_state = monitor_state
        self.token = secrets.token_urlsafe(32)
        token = self.token
        store_ref = store
        state_ref = monitor_state

        class Handler(BaseHTTPRequestHandler):
            server_version = "SENTINELLocal/0.3.1"
            def log_message(self, fmt: str, *args: Any) -> None:
                return
            def _headers(self, status: int, content_type: str = "application/json; charset=utf-8") -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
            def _json(self, status: int, payload: Any) -> None:
                body = json.dumps(payload, default=str).encode()
                self._headers(status)
                self.wfile.write(body)
            def do_GET(self) -> None:
                path = urlparse(self.path).path
                if path == "/":
                    page = _HTML.replace("__TOKEN__", token).encode()
                    self._headers(200, "text/html; charset=utf-8")
                    self.wfile.write(page); return
                if path == "/api/status":
                    state = state_ref()
                    self._json(200, {**state, "counts": store_ref.counts(), "poll_seconds": state.get("poll_seconds", 2)})
                elif path == "/api/connections": self._json(200, store_ref.list_rows("connections", 150))
                elif path == "/api/events": self._json(200, store_ref.list_rows("events", 100))
                elif path == "/api/features": self._json(200, store_ref.list_rows("feature_windows", 100))
                else: self._json(404, {"error": "not found"})
            def do_POST(self) -> None:
                if self.client_address[0] not in {"127.0.0.1", "::1"} or self.headers.get("X-Sentinel-Token") != token:
                    self._json(403, {"error": "forbidden"}); return
                length = int(self.headers.get("Content-Length", "0"))
                if length < 1 or length > 4096:
                    self._json(400, {"error": "invalid request size"}); return
                try:
                    payload = json.loads(self.rfile.read(length))
                    path = urlparse(self.path).path
                    if path == "/api/review":
                        store_ref.review_feature(int(payload["id"]), str(payload["decision"]))
                    elif path == "/api/trust":
                        ip = str(ipaddress.ip_address(payload["ip"]))
                        app = str(payload.get("process_name", "*"))[:64]
                        decision = str(payload["decision"])
                        if is_loopback_ip(ip) and decision != "revoke":
                            raise ValueError("localhost/loopback destinations are excluded from new trust decisions")
                        if decision == "approve": store_ref.set_trust(ip, app, "APPROVED", days=30)
                        elif decision == "reject": store_ref.set_trust(ip, app, "REJECTED", days=30)
                        elif decision == "revoke": store_ref.revoke_trust(ip, app)
                        else: raise ValueError("decision must be approve, reject, or revoke")
                    else:
                        self._json(404, {"error": "not found"}); return
                    self._json(200, {"ok": True})
                except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                    self._json(400, {"error": str(exc)})

        self.httpd = ThreadingHTTPServer((host, port), Handler)
        self.httpd.daemon_threads = True

    def serve_forever(self) -> None:
        self.httpd.serve_forever(poll_interval=0.5)

    def shutdown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
