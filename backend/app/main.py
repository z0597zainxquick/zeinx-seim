"""
main.py — FastAPI entrypoint for the ZEINX CYBER backend.

Phase 7 adds: a full paginated/filterable alerts list + an endpoint to
change an alert's status (open -> investigating -> resolved/false_positive),
which the new Alerts page in the frontend uses.
"""

import os
import threading
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Depends, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
from psycopg2.extras import Json

from db import get_cursor
from auth import verify_password, create_access_token, get_current_username
import ingest_auth_log
import detection_engine
import ingest_honeypot
import ingest_agents
import security_scan

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("zeinx.api")

VALID_STATUSES = {"open", "investigating", "resolved", "false_positive"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    ingest_thread = threading.Thread(target=ingest_auth_log.run, daemon=True, name="auth-log-tailer")
    ingest_thread.start()
    log.info("Started background ingestion thread: %s", ingest_thread.name)

    detection_thread = threading.Thread(target=detection_engine.run, daemon=True, name="detection-engine")
    detection_thread.start()
    log.info("Started background detection thread: %s", detection_thread.name)

    honeypot_thread = threading.Thread(target=ingest_honeypot.run, daemon=True, name="honeypot-listener")
    honeypot_thread.start()
    log.info("Started background honeypot thread: %s", honeypot_thread.name)

    threading.Thread(target=ingest_agents.run, daemon=True, name="agent-receiver").start()

    yield
    log.info("Shutting down")


app = FastAPI(title="ZEINX CYBER API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------ health --
@app.get("/health")
def health():
    with get_cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM raw_logs")
        raw_total = cur.fetchone()["n"]
        cur.execute("SELECT count(*) AS n FROM alerts")
        alert_total = cur.fetchone()["n"]
    return {"status": "ok", "raw_logs_stored": raw_total, "alerts_created": alert_total}


# -------------------------------------------------------------------- auth 
class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str


# ------------------------------------------------- login brute-force guard -
MAX_LOGIN_FAILURES = 5
FAILURE_WINDOW_SECONDS = 60
LOCKOUT_SECONDS = 300

_attempts = {}       # ip -> timestamps of recent attempts
_locked_until = {}   # ip -> time the lock ends
_login_lock = threading.Lock()


def _locked_error(seconds: int) -> HTTPException:
    return HTTPException(
        status_code=429,
        detail=f"Too many failed attempts. Try again in {seconds} seconds.",
        headers={"Retry-After": str(seconds)},
    )


def _register_attempt(ip: str):
    """Counted before the password check, so parallel requests cannot slip past."""
    now = time.monotonic()
    with _login_lock:
        remaining = _locked_until.get(ip, 0) - now
        if remaining > 0:
            raise _locked_error(int(remaining) + 1)
        recent = [t for t in _attempts.get(ip, []) if now - t < FAILURE_WINDOW_SECONDS]
        if len(recent) >= MAX_LOGIN_FAILURES:
            raise _locked_error(FAILURE_WINDOW_SECONDS)
        _attempts[ip] = recent + [now]


def _record_login(ip: str, username: str, success: bool):
    name = "".join(c for c in username if c.isprintable())[:50]
    event = "console_login" if success else "console_failed_login"
    with get_cursor() as cur:
        # username column stays empty so console logins don't show up as OS users
        cur.execute(
            "INSERT INTO raw_logs (source_type, event_type, source_ip, raw_message) VALUES ('console', %s, %s, %s)",
            (event, ip, f"{event} user={name} from {ip}"),
        )


def _after_failure(ip: str):
    now = time.monotonic()
    with _login_lock:
        if len(_attempts.get(ip, [])) < MAX_LOGIN_FAILURES or _locked_until.get(ip, 0) > now:
            return
        _locked_until[ip] = now + LOCKOUT_SECONDS
        _attempts.pop(ip, None)
    message = f"Console brute force: {MAX_LOGIN_FAILURES} failed logins from {ip}, locked for {LOCKOUT_SECONDS}s"
    with get_cursor() as cur:
        cur.execute(
            "INSERT INTO alerts (severity, message, source_ip, status) VALUES ('high', %s, %s, 'open')",
            (message, ip),
        )
    log.warning(message)


@app.post("/api/auth/login", response_model=TokenResponse)
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    ip = request.client.host
    _register_attempt(ip)

    with get_cursor() as cur:
        cur.execute(
            "SELECT username, password_hash, is_active FROM users WHERE username = %s",
            (form_data.username,),
        )
        user = cur.fetchone()

    if not user or not user["is_active"] or not verify_password(form_data.password, user["password_hash"]):
        _record_login(ip, form_data.username, success=False)
        _after_failure(ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    with _login_lock:
        _attempts.pop(ip, None)
    _record_login(ip, form_data.username, success=True)

    with get_cursor() as cur:
        cur.execute("UPDATE users SET last_login_at = now() WHERE username = %s", (form_data.username,))

    token = create_access_token({"sub": user["username"]})
    return TokenResponse(access_token=token, username=user["username"])


# ----------------------------------------------------------- protected API --
@app.get("/api/logs/recent")
def recent_logs(limit: int = 50, _user: str = Depends(get_current_username)):
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT rl.id, rl.event_type, rl.username, rl.source_ip,
                   rl.raw_message, rl.received_at, h.hostname
            FROM raw_logs rl
            LEFT JOIN hosts h ON h.id = rl.host_id
            ORDER BY rl.received_at DESC
            LIMIT %s
            """,
            (limit,),
        )
        return cur.fetchall()


@app.get("/api/alerts/recent")
def recent_alerts(limit: int = 50, severity: str = None, _user: str = Depends(get_current_username)):
    with get_cursor() as cur:
        if severity and severity != "all":
            cur.execute(
                """
                SELECT a.id, a.severity, a.message, a.source_ip, a.status,
                       a.created_at, h.hostname, dr.name AS rule_name
                FROM alerts a
                LEFT JOIN hosts h ON h.id = a.host_id
                LEFT JOIN detection_rules dr ON dr.id = a.rule_id
                WHERE a.severity = %s
                ORDER BY a.created_at DESC
                LIMIT %s
                """,
                (severity, limit),
            )
        else:
            cur.execute(
                """
                SELECT a.id, a.severity, a.message, a.source_ip, a.status,
                       a.created_at, h.hostname, dr.name AS rule_name
                FROM alerts a
                LEFT JOIN hosts h ON h.id = a.host_id
                LEFT JOIN detection_rules dr ON dr.id = a.rule_id
                ORDER BY a.created_at DESC
                LIMIT %s
                """,
                (limit,),
            )
        return cur.fetchall()


@app.get("/api/alerts")
def list_alerts(
    limit: int = 25,
    offset: int = 0,
    severity: str = None,
    status_filter: str = None,
    search: str = None,
    _user: str = Depends(get_current_username),
):
    """Full alert list for the Alerts page: pagination + severity/status/text filters."""
    where = []
    params = []

    if severity and severity != "all":
        where.append("a.severity = %s")
        params.append(severity)
    if status_filter and status_filter != "all":
        where.append("a.status = %s")
        params.append(status_filter)
    if search:
        where.append("(a.message ILIKE %s OR h.hostname ILIKE %s OR a.source_ip::text ILIKE %s)")
        like = f"%{search}%"
        params.extend([like, like, like])

    where_clause = f"WHERE {' AND '.join(where)}" if where else ""

    with get_cursor() as cur:
        cur.execute(
            f"""
            SELECT count(*) AS n
            FROM alerts a
            LEFT JOIN hosts h ON h.id = a.host_id
            {where_clause}
            """,
            params,
        )
        total = cur.fetchone()["n"]

        cur.execute(
            f"""
            SELECT a.id, a.severity, a.message, a.source_ip, a.status,
                   a.created_at, a.resolved_at, h.hostname, dr.name AS rule_name
            FROM alerts a
            LEFT JOIN hosts h ON h.id = a.host_id
            LEFT JOIN detection_rules dr ON dr.id = a.rule_id
            {where_clause}
            ORDER BY a.created_at DESC
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        )
        rows = cur.fetchall()

    return {"total": total, "limit": limit, "offset": offset, "alerts": rows}


class AlertStatusUpdate(BaseModel):
    status: str


@app.patch("/api/alerts/{alert_id}")
def update_alert_status(alert_id: str, body: AlertStatusUpdate, _user: str = Depends(get_current_username)):
    if body.status not in VALID_STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {sorted(VALID_STATUSES)}")

    with get_cursor() as cur:
        if body.status in ("resolved", "false_positive"):
            cur.execute(
                "UPDATE alerts SET status = %s, resolved_at = now() WHERE id = %s RETURNING id",
                (body.status, alert_id),
            )
        else:
            cur.execute(
                "UPDATE alerts SET status = %s, resolved_at = NULL WHERE id = %s RETURNING id",
                (body.status, alert_id),
            )
        row = cur.fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"id": row["id"], "status": body.status}


@app.get("/api/alerts/{alert_id}/reputation")
def check_alert_source_reputation(alert_id: str, _user: str = Depends(get_current_username)):
    """On-demand AbuseIPDB lookup for the IP that triggered a specific alert
    — this is where reputation checks are actually useful (attacker IPs),
    as opposed to checking your own internal asset IPs."""
    with get_cursor() as cur:
        cur.execute("SELECT source_ip FROM alerts WHERE id = %s", (alert_id,))
        row = cur.fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    if not row["source_ip"]:
        raise HTTPException(status_code=422, detail="This alert has no source IP on file")

    return security_scan.check_ip_reputation(str(row["source_ip"]))


@app.get("/api/stats/overview")
def stats_overview(_user: str = Depends(get_current_username)):
    with get_cursor() as cur:
        cur.execute(
            "SELECT severity, count(*) AS n FROM alerts WHERE status = 'open' GROUP BY severity"
        )
        severity_rows = cur.fetchall()
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for row in severity_rows:
            severity_counts[row["severity"]] = row["n"]

        cur.execute(
            """
            SELECT date_trunc('minute', received_at) AS minute, count(*) AS n
            FROM raw_logs WHERE received_at > now() - interval '30 minutes'
            GROUP BY minute ORDER BY minute
            """
        )
        events_by_minute = {row["minute"]: row["n"] for row in cur.fetchall()}

        cur.execute(
            """
            SELECT date_trunc('minute', created_at) AS minute, count(*) AS n
            FROM alerts WHERE created_at > now() - interval '30 minutes'
            GROUP BY minute ORDER BY minute
            """
        )
        threats_by_minute = {row["minute"]: row["n"] for row in cur.fetchall()}

        timeline = []
        for minute in sorted(set(events_by_minute) | set(threats_by_minute)):
            timeline.append({
                "t": minute.strftime("%H:%M"),
                "events": events_by_minute.get(minute, 0),
                "threats": threats_by_minute.get(minute, 0),
            })

        cur.execute(
            """
            SELECT h.hostname, count(*) AS n
            FROM alerts a JOIN hosts h ON h.id = a.host_id
            WHERE a.created_at > now() - interval '24 hours'
            GROUP BY h.hostname ORDER BY n DESC LIMIT 5
            """
        )
        top_hosts = cur.fetchall()

    return {
        "severity_counts": severity_counts,
        "timeline": timeline,
        "top_hosts": top_hosts,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


# ------------------------------------------------------------------ assets --
@app.post("/api/network/discover")
def discover_network(_user: str = Depends(get_current_username)):
    """Ping-sweeps the configured NETWORK_CIDR and upserts every device that
    answers into the hosts table — this is how phones, laptops, etc. on your
    Wi-Fi show up on the Assets page."""
    result = security_scan.discover_network_hosts()
    if not result.get("ok"):
        raise HTTPException(status_code=422, detail=result.get("error"))

    added, updated = 0, 0
    with get_cursor() as cur:
        for h in result["hosts"]:
            display_name = h["hostname"] or h["ip"]
            cur.execute("SELECT id FROM hosts WHERE ip_address = %s", (h["ip"],))
            existing = cur.fetchone()
            if existing:
                cur.execute(
                    "UPDATE hosts SET last_seen_at = now(), status = 'active' WHERE id = %s",
                    (existing["id"],),
                )
                updated += 1
            else:
                cur.execute(
                    """
                    INSERT INTO hosts (hostname, ip_address, os_type, status, last_seen_at)
                    VALUES (%s, %s, 'other', 'active', now())
                    ON CONFLICT (hostname) DO NOTHING
                    """,
                    (display_name, h["ip"]),
                )
                added += 1

    return {"cidr": result["cidr"], "discovered": len(result["hosts"]), "added": added, "updated": updated}


@app.get("/api/hosts")
def list_hosts(_user: str = Depends(get_current_username)):
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT h.id, h.hostname, h.ip_address, h.os_type, h.status,
                   h.last_seen_at, h.added_at,
                   sa.risk_score AS latest_risk_score,
                   sa.created_at AS latest_assessment_at
            FROM hosts h
            LEFT JOIN LATERAL (
                SELECT risk_score, created_at
                FROM security_assessments
                WHERE host_id = h.id
                ORDER BY created_at DESC
                LIMIT 1
            ) sa ON true
            ORDER BY h.hostname
            """
        )
        return cur.fetchall()


@app.post("/api/hosts/{host_id}/assess")
def run_security_assessment(host_id: str, _user: str = Depends(get_current_username)):
    """Runs an on-demand Nmap service-version scan + AbuseIPDB reputation
    lookup for a host, blends them with its recent alert history into a
    single risk score, stores the result, and returns it. Synchronous — a
    -sV scan typically takes 10-60s, so the frontend shows a loading state."""
    with get_cursor() as cur:
        cur.execute("SELECT id, hostname, ip_address FROM hosts WHERE id = %s", (host_id,))
        host = cur.fetchone()

    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    if not host["ip_address"]:
        raise HTTPException(status_code=422, detail="Host has no IP address on file")

    target = str(host["ip_address"])

    with get_cursor() as cur:
        cur.execute(
            "SELECT count(*) AS n FROM alerts WHERE host_id = %s AND created_at > now() - interval '30 days'",
            (host_id,),
        )
        alert_count_30d = cur.fetchone()["n"]

    result = security_scan.run_full_assessment(target, alert_count_30d=alert_count_30d)

    with get_cursor() as cur:
        cur.execute(
            """
            INSERT INTO security_assessments (host_id, port_scan, reputation, risk_score)
            VALUES (%s, %s, %s, %s)
            RETURNING id, created_at
            """,
            (host_id, Json(result["port_scan"]), Json(result["reputation"]), result["risk"]["score"]),
        )
        saved = cur.fetchone()

    return {
        "assessment_id": saved["id"],
        "created_at": saved["created_at"],
        "hostname": host["hostname"],
        "target": target,
        "alert_count_30d": alert_count_30d,
        **result,
    }


@app.get("/api/hosts/{host_id}/assessments/latest")
def latest_assessment(host_id: str, _user: str = Depends(get_current_username)):
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT id, port_scan, reputation, created_at
            FROM security_assessments
            WHERE host_id = %s
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (host_id,),
        )
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="No assessment yet for this host")
    return row


# --------------------------------------------------------- detection rules --
class RuleCreate(BaseModel):
    name: str
    description: str = ""
    severity: str
    condition_pattern: str = ""
    threshold_count: int | None = None
    threshold_window_seconds: int | None = None
    is_enabled: bool = True


class RuleUpdate(BaseModel):
    name: str = None
    description: str = None
    severity: str = None
    condition_pattern: str = None
    threshold_count: int | None = None
    threshold_window_seconds: int | None = None
    is_enabled: bool = None


VALID_SEVERITIES = {"critical", "high", "medium", "low"}


@app.get("/api/rules")
def list_rules(_user: str = Depends(get_current_username)):
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT id, name, description, severity, condition_pattern,
                   threshold_count, threshold_window_seconds, is_enabled,
                   created_at, updated_at
            FROM detection_rules
            ORDER BY created_at
            """
        )
        return cur.fetchall()


@app.post("/api/rules")
def create_rule(body: RuleCreate, _user: str = Depends(get_current_username)):
    if body.severity not in VALID_SEVERITIES:
        raise HTTPException(status_code=422, detail=f"severity must be one of {sorted(VALID_SEVERITIES)}")

    with get_cursor() as cur:
        cur.execute(
            """
            INSERT INTO detection_rules
                (name, description, severity, condition_pattern, threshold_count, threshold_window_seconds, is_enabled)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (body.name, body.description, body.severity, body.condition_pattern,
             body.threshold_count, body.threshold_window_seconds, body.is_enabled),
        )
        row = cur.fetchone()
    return {"id": row["id"]}


@app.patch("/api/rules/{rule_id}")
def update_rule(rule_id: str, body: RuleUpdate, _user: str = Depends(get_current_username)):
    updates = {k: v for k, v in body.dict().items() if v is not None}
    if not updates:
        raise HTTPException(status_code=422, detail="No fields to update")
    if "severity" in updates and updates["severity"] not in VALID_SEVERITIES:
        raise HTTPException(status_code=422, detail=f"severity must be one of {sorted(VALID_SEVERITIES)}")

    set_clause = ", ".join(f"{k} = %s" for k in updates)
    params = list(updates.values()) + [rule_id]

    with get_cursor() as cur:
        cur.execute(
            f"UPDATE detection_rules SET {set_clause}, updated_at = now() WHERE id = %s RETURNING id",
            params,
        )
        row = cur.fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"id": row["id"]}


@app.delete("/api/rules/{rule_id}")
def delete_rule(rule_id: str, _user: str = Depends(get_current_username)):
    with get_cursor() as cur:
        cur.execute("DELETE FROM detection_rules WHERE id = %s RETURNING id", (rule_id,))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"deleted": True}


# ------------------------------------- user behavior (UBA) -
@app.get("/api/users/behavior")
def user_behavior(_user: str = Depends(get_current_username)):
    """User Behavior Analytics — derived entirely from usernames actually
    observed in raw_logs (SSH logins, invalid users, sudo usage). This is
    distinct from the `users` table, which holds ZEINX console login
    accounts (admin/analyst/viewer), not OS-level system users."""
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT
                username,
                count(*) FILTER (WHERE event_type IN ('ssh_failed_login', 'win_failed_login')) AS failed_logins,
                count(*) FILTER (WHERE event_type IN ('ssh_accepted_login', 'win_accepted_login')) AS successful_logins,
                count(*) FILTER (WHERE event_type = 'ssh_invalid_user') AS invalid_attempts,
                count(*) FILTER (WHERE event_type = 'sudo_command') AS sudo_commands,
                max(received_at) AS last_seen
            FROM raw_logs
            WHERE username IS NOT NULL
            GROUP BY username
            ORDER BY last_seen DESC
            """
        )
        rows = cur.fetchall()

    now = datetime.now(timezone.utc)
    results = []
    for row in rows:
        failed = row["failed_logins"] or 0
        invalid = row["invalid_attempts"] or 0
        sudo = row["sudo_commands"] or 0

        failed_component = min(failed * 15, 50)
        invalid_component = min(invalid * 10, 30)
        sudo_component = min(max(0, sudo - 5) * 2, 20)
        risk_score = min(failed_component + invalid_component + sudo_component, 100)

        if risk_score >= 80:
            tier = "critical"
        elif risk_score >= 60:
            tier = "high"
        elif risk_score >= 30:
            tier = "medium"
        else:
            tier = "low"

        if row["username"] == "root":
            privilege = "Root"
        elif sudo > 0:
            privilege = "Admin"
        else:
            privilege = "Standard"

        is_active = row["last_seen"] and (now - row["last_seen"]).total_seconds() < 300

        results.append({
            "username": row["username"],
            "privilege": privilege,
            "status": "Active" if is_active else "Idle",
            "last_seen": row["last_seen"],
            "failed_logins": failed,
            "successful_logins": row["successful_logins"] or 0,
            "invalid_attempts": invalid,
            "sudo_commands": sudo,
            "risk_score": risk_score,
            "risk_tier": tier,
        })

    results.sort(key=lambda r: r["risk_score"], reverse=True)
    return results


@app.get("/api/log-sources")
def list_log_sources(_user: str = Depends(get_current_username)):
    """Health view for each ingestion pipeline: whether it's actively
    sending data, its current throughput (for file-based sources), and how
    long since it was last heard from. Feeds the Log Sources page."""
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT ls.id, ls.source_type, ls.display_name, ls.source_kind,
                   ls.is_enabled, ls.last_ingested_at, h.hostname
            FROM log_sources ls
            LEFT JOIN hosts h ON h.id = ls.host_id
            ORDER BY ls.display_name
            """
        )
        sources = cur.fetchall()

        now = datetime.now(timezone.utc)
        results = []
        for s in sources:
            eps = None
            if s["source_kind"] == "File":
                cur.execute(
                    """
                    SELECT count(*) AS n FROM raw_logs
                    WHERE source_type = %s AND received_at > now() - interval '60 seconds'
                    """,
                    (s["source_type"],),
                )
                eps = round(cur.fetchone()["n"] / 60, 2)

            seconds_since_last = None
            is_active = False
            if s["last_ingested_at"]:
                seconds_since_last = int((now - s["last_ingested_at"]).total_seconds())
                is_active = seconds_since_last < 90

            results.append({
                "id": s["id"],
                "source_type": s["source_type"],
                "display_name": s["display_name"] or s["source_type"],
                "source_kind": s["source_kind"],
                "hostname": s["hostname"],
                "is_enabled": s["is_enabled"],
                "eps": eps,
                "status": "Active" if is_active else "Inactive",
                "last_ingested_at": s["last_ingested_at"],
                "seconds_since_last": seconds_since_last,
            })

    return results


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.getenv("API_HOST", "127.0.0.1"), port=8000)
