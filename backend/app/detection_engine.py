"""
detection_engine.py — Phase 5+12+14: turns raw_logs into alerts, reading
each rule's enabled/threshold state from detection_rules on every cycle
(so the Detection Rules page controls real behavior), plus a log-source
silence check that fires a critical alert if any enabled source stops
sending data past its configured window.
"""

import time
import logging

from db import get_cursor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("zeinx.detection")

POLL_INTERVAL_SECONDS = 15
ALERT_COOLDOWN_SECONDS = 300

DEFAULT_BURST_THRESHOLD = 5
DEFAULT_BURST_WINDOW_SECONDS = 60
DEFAULT_SILENCE_WINDOW_SECONDS = 120


def _get_rule(cur, rule_name: str):
    cur.execute(
        """
        SELECT id, is_enabled, severity, threshold_count, threshold_window_seconds
        FROM detection_rules WHERE name = %s
        """,
        (rule_name,),
    )
    return cur.fetchone()


def _recently_alerted(cur, rule_id: str, source_ip: str) -> bool:
    cur.execute(
        """
        SELECT 1 FROM alerts
        WHERE rule_id = %s AND source_ip = %s
          AND created_at > now() - interval '%s seconds'
        LIMIT 1
        """,
        (rule_id, source_ip, ALERT_COOLDOWN_SECONDS),
    )
    return cur.fetchone() is not None


def check_failed_login_bursts():
    with get_cursor() as cur:
        rule = _get_rule(cur, "Failed logon burst")
        if not rule:
            log.warning("Rule 'Failed logon burst' not found in detection_rules — skipping")
            return
        if not rule["is_enabled"]:
            return

        threshold = rule["threshold_count"] or DEFAULT_BURST_THRESHOLD
        window = rule["threshold_window_seconds"] or DEFAULT_BURST_WINDOW_SECONDS

        cur.execute(
            """
            SELECT source_ip, host_id, username, count(*) AS attempts
            FROM raw_logs
            WHERE event_type IN ('ssh_failed_login', 'win_failed_login')
              AND received_at > now() - interval '%s seconds'
              AND source_ip IS NOT NULL
            GROUP BY source_ip, host_id, username
            HAVING count(*) >= %s
            """,
            (window, threshold),
        )
        bursts = cur.fetchall()

        for row in bursts:
            source_ip = str(row["source_ip"])
            if _recently_alerted(cur, rule["id"], source_ip):
                continue

            message = (
                f"{row['attempts']} failed login attempts from {source_ip} "
                f"(user: {row['username'] or 'varied'}) in the last {window}s"
            )
            cur.execute(
                """
                INSERT INTO alerts (rule_id, host_id, severity, message, source_ip, status)
                VALUES (%s, %s, %s, %s, %s, 'open')
                """,
                (rule["id"], row["host_id"], rule["severity"], message, source_ip),
            )
            log.info("ALERT created: %s", message)


def check_invalid_user_attempts():
    with get_cursor() as cur:
        rule = _get_rule(cur, "Invalid user attempt")
        if not rule:
            log.warning("Rule 'Invalid user attempt' not found in detection_rules — skipping")
            return
        if not rule["is_enabled"]:
            return

        cur.execute(
            """
            SELECT source_ip, host_id, username
            FROM raw_logs
            WHERE event_type = 'ssh_invalid_user'
              AND received_at > now() - interval '%s seconds'
              AND source_ip IS NOT NULL
            GROUP BY source_ip, host_id, username
            """,
            (POLL_INTERVAL_SECONDS * 2,),
        )
        rows = cur.fetchall()
        for row in rows:
            source_ip = str(row["source_ip"])
            if _recently_alerted(cur, rule["id"], source_ip):
                continue

            message = f"Invalid user '{row['username']}' attempted from {source_ip}"
            cur.execute(
                """
                INSERT INTO alerts (rule_id, host_id, severity, message, source_ip, status)
                VALUES (%s, %s, %s, %s, %s, 'open')
                """,
                (rule["id"], row["host_id"], rule["severity"], message, source_ip),
            )
            log.info("ALERT created: %s", message)


def check_log_source_silence():
    """Fires a critical alert if any enabled log source hasn't sent data
    within its configured window — a source going quiet can mean a crashed
    collector, or an attacker disabling logging to cover their tracks."""
    with get_cursor() as cur:
        rule = _get_rule(cur, "Log Source Silence")
        if not rule:
            log.warning("Rule 'Log Source Silence' not found in detection_rules — skipping")
            return
        if not rule["is_enabled"]:
            return

        window = rule["threshold_window_seconds"] or DEFAULT_SILENCE_WINDOW_SECONDS

        cur.execute(
            """
            SELECT id, display_name, source_type, host_id, last_ingested_at
            FROM log_sources
            WHERE is_enabled = true
              AND last_ingested_at IS NOT NULL
              AND last_ingested_at < now() - interval '%s seconds'
            """,
            (window,),
        )
        silent_sources = cur.fetchall()

        for src in silent_sources:
            cur.execute(
                """
                SELECT 1 FROM alerts
                WHERE rule_id = %s AND message LIKE %s
                  AND created_at > now() - interval '%s seconds'
                LIMIT 1
                """,
                (rule["id"], f"%{src['display_name']}%", ALERT_COOLDOWN_SECONDS),
            )
            if cur.fetchone():
                continue

            message = (
                f"Log source '{src['display_name']}' has gone silent — no data received "
                f"in over {window}s. This can indicate a crashed collector or an attacker "
                f"disabling logging to cover their tracks."
            )
            cur.execute(
                """
                INSERT INTO alerts (rule_id, host_id, severity, message, status)
                VALUES (%s, %s, %s, %s, 'open')
                """,
                (rule["id"], src["host_id"], rule["severity"], message),
            )
            log.info("ALERT created: %s", message)


BUILTIN_RULES = ["Failed logon burst", "Invalid user attempt", "Log Source Silence", "Honeypot Triggered",
                 "Login success after failures"]


def check_custom_rules():
    """Rules created in the UI. condition_pattern is either
    'event:<event_type>' or 'contains:<text in the log line>'."""
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT id, name, severity, condition_pattern, threshold_count, threshold_window_seconds
            FROM detection_rules WHERE is_enabled AND NOT (name = ANY(%s))
            """,
            (BUILTIN_RULES,),
        )
        for rule in cur.fetchall():
            kind, _, value = rule["condition_pattern"].partition(":")
            kind, value = kind.strip().lower(), value.strip()
            if kind not in ("event", "contains") or not value:
                continue

            # column name is chosen from two constants, never from user input
            condition = "event_type = %s" if kind == "event" else "strpos(lower(raw_message), lower(%s)) > 0"
            threshold = max(rule["threshold_count"] or 1, 1)
            # never shorter than two poll cycles, so no event slips between checks
            window = max(rule["threshold_window_seconds"] or 60, POLL_INTERVAL_SECONDS * 2)

            cur.execute(
                f"""
                SELECT source_ip, host_id, username, count(*) AS n
                FROM raw_logs
                WHERE {condition} AND received_at > now() - make_interval(secs => %s)
                GROUP BY source_ip, host_id, username
                HAVING count(*) >= %s
                """,
                (value, window, threshold),
            )
            for row in cur.fetchall():
                who = f"{row['source_ip'] or 'local'} (user: {row['username'] or 'unknown'})"
                cur.execute(
                    """
                    SELECT 1 FROM alerts
                    WHERE rule_id = %s AND strpos(message, %s) > 0
                      AND created_at > now() - make_interval(secs => %s)
                    LIMIT 1
                    """,
                    (rule["id"], who, ALERT_COOLDOWN_SECONDS),
                )
                if cur.fetchone():
                    continue
                message = f"{rule['name']}: {row['n']} matching events from {who} in {window}s"
                cur.execute(
                    """
                    INSERT INTO alerts (rule_id, host_id, severity, message, source_ip, status)
                    VALUES (%s, %s, %s, %s, %s, 'open')
                    """,
                    (rule["id"], row["host_id"], rule["severity"], message, row["source_ip"]),
                )
                log.info("ALERT created: %s", message)


def check_success_after_failures():
    """Correlation: an accepted login preceded by several failures from the same IP."""
    with get_cursor() as cur:
        rule = _get_rule(cur, "Login success after failures")
        if not rule or not rule["is_enabled"]:
            return
        threshold = rule["threshold_count"] or 3
        window = rule["threshold_window_seconds"] or 300

        cur.execute(
            """
            SELECT s.source_ip, s.host_id, s.username, count(*) AS failures
            FROM raw_logs s
            JOIN raw_logs f
              ON f.source_ip = s.source_ip AND f.event_type IN ('ssh_failed_login', 'win_failed_login')
             AND f.received_at <= s.received_at
             AND f.received_at > s.received_at - make_interval(secs => %s)
            WHERE s.event_type IN ('ssh_accepted_login', 'win_accepted_login')
              AND s.received_at > now() - interval '60 seconds'
            GROUP BY s.id
            HAVING count(*) >= %s
            """,
            (window, threshold),
        )
        for row in cur.fetchall():
            source_ip = str(row["source_ip"])
            if _recently_alerted(cur, rule["id"], source_ip):
                continue
            message = (
                f"Successful login for '{row['username']}' from {source_ip} "
                f"after {row['failures']} failed attempts: possible guessed password"
            )
            cur.execute(
                """
                INSERT INTO alerts (rule_id, host_id, severity, message, source_ip, status)
                VALUES (%s, %s, %s, %s, %s, 'open')
                """,
                (rule["id"], row["host_id"], rule["severity"], message, source_ip),
            )
            log.info("ALERT created: %s", message)


def run():
    log.info("Detection engine started (poll every %ss)", POLL_INTERVAL_SECONDS)
    while True:
        try:
            check_failed_login_bursts()
            check_invalid_user_attempts()
            check_log_source_silence()
            check_custom_rules()
            check_success_after_failures()
        except Exception:
            log.exception("Detection cycle failed, continuing")
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
