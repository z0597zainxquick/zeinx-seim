"""
ingest_auth_log.py — tails /var/log/auth.log (Debian/Kali/Ubuntu SSH & sudo
log) and stores every new line into raw_logs, with a best-effort parse of
common event types. Also "touches" its log_sources row on every line
processed, so the Log Sources health page (and the silence-detection rule)
know this source is alive.
"""

import os
import re
import time
import logging

from db import get_cursor, get_or_create_host, touch_log_source

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("zeinx.ingest.linux_auth")

AUTH_LOG_PATH = os.getenv("AUTH_LOG_PATH", "/var/log/auth.log")
LOCAL_HOSTNAME = os.getenv("LOCAL_HOSTNAME", "kali-local")
SOURCE_TYPE = "linux_auth"

PATTERNS = [
    (
        "ssh_failed_login",
        re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+)"),
    ),
    (
        "ssh_accepted_login",
        re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)"),
    ),
    (
        "ssh_invalid_user",
        re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"),
    ),
    (
        "sudo_command",
        re.compile(r"sudo:\s*(?P<user>\S+) : .*COMMAND="),
    ),
]


def parse_line(line: str):
    for event_type, pattern in PATTERNS:
        match = pattern.search(line)
        if match:
            groups = match.groupdict()
            return event_type, groups.get("user"), groups.get("ip")
    return None, None, None


def store_line(host_id: str, raw_line: str):
    event_type, username, source_ip = parse_line(raw_line)
    with get_cursor() as cur:
        cur.execute(
            """
            INSERT INTO raw_logs (host_id, source_type, event_type, username, source_ip, raw_message)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (host_id, SOURCE_TYPE, event_type, username, source_ip, raw_line.strip()),
        )
    touch_log_source(SOURCE_TYPE)
    if event_type:
        log.info("stored event_type=%s user=%s ip=%s", event_type, username, source_ip)


def tail_file(path: str, poll_interval: float = 1.0):
    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line:
                yield line
            else:
                time.sleep(poll_interval)


def run():
    if not os.path.exists(AUTH_LOG_PATH):
        log.error("Auth log not found at %s — is this Linux, and do you have permission to read it?", AUTH_LOG_PATH)
        return

    host_id = get_or_create_host(LOCAL_HOSTNAME, os_type="linux")
    log.info("Tailing %s for host_id=%s (hostname=%s)", AUTH_LOG_PATH, host_id, LOCAL_HOSTNAME)

    for line in tail_file(AUTH_LOG_PATH):
        try:
            store_line(host_id, line)
        except Exception:
            log.exception("Failed to store log line, continuing")


if __name__ == "__main__":
    run()
