"""
ingest_agents.py - receives logs from remote agents on its own port, so the
dashboard API can stay on 127.0.0.1. Every request is signed (HMAC-SHA256) with
a per-agent key from backend/agents.json; the key itself never crosses the wire.
Logs are NOT encrypted: lab networks only.
Disabled unless AGENT_PORT is set in .env.
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from db import get_cursor, get_or_create_host

log = logging.getLogger("zeinx.agents")

KEYS_FILE = Path(__file__).resolve().parent.parent / "agents.json"
MAX_BODY = 512 * 1024
MAX_SKEW_SECONDS = 600
EVENT_TYPES = {"win_failed_login", "win_accepted_login", "win_user_created",
               "win_admin_added", "win_log_cleared"}
_seen = {}  # signature -> time, rejects replayed requests


def _clean(value, limit):
    return "".join(c for c in str(value or "") if c.isprintable())[:limit] or None


def _ip_or(value, fallback):
    try:
        addr = ipaddress.ip_address(str(value))
        return fallback if addr.is_loopback else str(addr)
    except ValueError:
        return fallback


def _store(name, agent_ip, events):
    source = f"win_{name}"
    host_id = get_or_create_host(name, os_type="windows")
    with get_cursor() as cur:
        cur.execute("UPDATE hosts SET ip_address = %s, last_seen_at = now() WHERE id = %s", (agent_ip, host_id))
        cur.execute(
            """
            INSERT INTO log_sources (host_id, source_type, display_name, source_kind)
            SELECT %s, %s, %s, 'Network'
             WHERE NOT EXISTS (SELECT 1 FROM log_sources WHERE source_type = %s)
            """,
            (host_id, source, f"Windows agent {name}", source),
        )
        for e in events:
            if e.get("type") not in EVENT_TYPES:
                continue
            cur.execute(
                """
                INSERT INTO raw_logs (host_id, source_type, event_type, username, source_ip, raw_message)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (host_id, source, e["type"], _clean(e.get("user"), 100),
                 _ip_or(e.get("ip"), agent_ip), _clean(e.get("message"), 1000) or e["type"]),
            )
        cur.execute("UPDATE log_sources SET last_ingested_at = now() WHERE source_type = %s", (source,))


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *args):
        pass

    def _reply(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if self.path != "/ingest" or not 0 < length <= MAX_BODY:
                return self._reply(400)
            body = self.rfile.read(length)
            name = self.headers.get("X-Agent", "")
            stamp = self.headers.get("X-Timestamp", "")
            signature = self.headers.get("X-Signature", "")
            keys = json.loads(KEYS_FILE.read_text()) if KEYS_FILE.exists() else {}
            key = keys.get(name)
            expected = hmac.new((key or "none").encode(), stamp.encode() + b"\n" + body, hashlib.sha256).hexdigest()
            now = time.time()
            if not key or not hmac.compare_digest(expected.encode(), signature.encode("latin-1")) \
                    or abs(now - int(stamp)) > MAX_SKEW_SECONDS or signature in _seen:
                log.warning("Rejected agent request from %s (bad key, clock or replay)", self.client_address[0])
                return self._reply(401)
            for old, at in list(_seen.items()):
                if now - at > 2 * MAX_SKEW_SECONDS:
                    _seen.pop(old, None)
            _store(name, self.client_address[0], json.loads(body).get("events", []))
            _seen[signature] = now
            self._reply(204)
        except Exception:
            log.exception("Agent request failed")
            self._reply(500)


def run():
    port = os.getenv("AGENT_PORT", "")
    if not port:
        return
    server = ThreadingHTTPServer((os.getenv("AGENT_HOST", "0.0.0.0"), int(port)), Handler)
    log.info("Agent receiver listening on port %s", port)
    server.serve_forever()
