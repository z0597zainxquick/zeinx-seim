"""
ingest_honeypot.py — lightweight low-interaction honeypot listener.

Design:
- Listens on 127.0.0.1:8888 (local-only for now). Do NOT expose this to the
  internet without further hardening — it has no auth and is a deliberate
  decoy, not a production service.
- On any connection, sends a fake Apache banner, then closes immediately
  WITHOUT reading or processing anything the connecting party sends.
- Rate limiting: more than 5 connections/second from the same source IP are
  dropped silently — no banner sent, no DB write.
- Alert cooldown: repeated hits from the same IP within 5 minutes don't
  create a new alert row each time.
- Respects the "Honeypot Triggered" rule's enabled state (Phase 12).
- Touches its log_sources row on every accepted connection (Phase 14), even
  rate-limited ones — a rate-limited hit still proves the listener is alive.
"""

import os
import socket
import threading
import time
import logging
from collections import defaultdict, deque

from db import get_cursor, get_or_create_host, touch_log_source

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("zeinx.honeypot")

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8888
SOURCE_TYPE = "honeypot"
FAKE_BANNER = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Type: text/html\r\n\r\n"

RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW = 1.0
ALERT_COOLDOWN_SECONDS = 300

_connection_times = defaultdict(deque)
_last_alert_at = {}
_lock = threading.Lock()

_rule_id = None


def _resolve_rule_id():
    global _rule_id
    with get_cursor() as cur:
        cur.execute("SELECT id FROM detection_rules WHERE name = %s", ("Honeypot Triggered",))
        row = cur.fetchone()
        _rule_id = row["id"] if row else None
    if _rule_id is None:
        log.warning("Rule 'Honeypot Triggered' not found — alerts will have no rule_id. Run migration 003.")


def _rule_is_enabled() -> bool:
    if _rule_id is None:
        return True
    with get_cursor() as cur:
        cur.execute("SELECT is_enabled FROM detection_rules WHERE id = %s", (_rule_id,))
        row = cur.fetchone()
    return bool(row and row["is_enabled"])


def _is_rate_limited(ip: str) -> bool:
    now = time.time()
    with _lock:
        window = _connection_times[ip]
        while window and now - window[0] > RATE_LIMIT_WINDOW:
            window.popleft()
        window.append(now)
        return len(window) > RATE_LIMIT_MAX


def _should_create_new_alert(ip: str) -> bool:
    now = time.time()
    with _lock:
        last = _last_alert_at.get(ip, 0)
        if now - last < ALERT_COOLDOWN_SECONDS:
            return False
        _last_alert_at[ip] = now
        return True


def _write_alert(ip: str, host_id: str):
    message = f"Honeypot Triggered — connection from {ip} on port {LISTEN_PORT}"
    with get_cursor() as cur:
        cur.execute(
            """
            INSERT INTO alerts (rule_id, host_id, severity, message, source_ip, status)
            VALUES (%s, %s, COALESCE((SELECT severity FROM detection_rules WHERE id = %s), 'critical'), %s, %s, 'open')
            """,
            (_rule_id, host_id, _rule_id, message, ip),
        )
    log.info("ALERT created: %s", message)


def _handle_client(client_socket: socket.socket, addr, host_id: str):
    ip = addr[0]
    touch_log_source(SOURCE_TYPE)
    try:
        if _is_rate_limited(ip):
            return

        client_socket.settimeout(2)
        try:
            client_socket.sendall(FAKE_BANNER)
        except OSError:
            pass

        if not _rule_is_enabled():
            log.info("Honeypot hit from %s (rule disabled, not alerting)", ip)
        elif _should_create_new_alert(ip):
            _write_alert(ip, host_id)
        else:
            log.info("Honeypot hit from %s (repeat within cooldown, not re-logged)", ip)
    finally:
        client_socket.close()


def run():
    _resolve_rule_id()
    host_id = get_or_create_host(os.getenv("LOCAL_HOSTNAME", "kali-local"), os_type="linux")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((LISTEN_HOST, LISTEN_PORT))
    server.listen(50)
    log.info("Honeypot listening on %s:%s", LISTEN_HOST, LISTEN_PORT)

    while True:
        try:
            client_socket, addr = server.accept()
            threading.Thread(
                target=_handle_client, args=(client_socket, addr, host_id), daemon=True
            ).start()
        except Exception:
            log.exception("Honeypot accept loop error, continuing")


if __name__ == "__main__":
    run()
