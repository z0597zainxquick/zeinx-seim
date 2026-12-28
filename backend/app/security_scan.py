"""
security_scan.py — asset security assessment (deep port/service scan + risk
scoring) and standalone IP reputation lookups (used both for owned assets
and for attacker source IPs surfaced by alerts).

IMPORTANT: only ever scan hosts you own or have explicit authorization to
scan. Built for your own lab assets (kali-local, etc.), not third-party
infrastructure — port-scanning systems without permission is illegal in
most jurisdictions.
"""

import os
import re
import subprocess
import ipaddress
import logging

import requests

log = logging.getLogger("zeinx.security_scan")

NMAP_TIMEOUT_SECONDS = 90
DISCOVERY_TIMEOUT_SECONDS = 120
NETWORK_CIDR = os.getenv("NETWORK_CIDR", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def discover_network_hosts(cidr: str = None) -> dict:
    """Ping-sweeps a subnet (nmap -sn — host discovery only, no port scan)
    to find what's currently online. This is how the Assets page gets
    populated with real devices instead of only the seeded/manual hosts.

    Only run this against a network you own or administer (e.g. your own
    home Wi-Fi) — sweeping a subnet you don't control, or that has other
    people's devices on it without their knowledge, isn't appropriate even
    when it's technically just a ping scan.
    """
    cidr = cidr or NETWORK_CIDR
    if not cidr:
        return {"ok": False, "error": "NETWORK_CIDR is not set in .env"}

    try:
        proc = subprocess.run(
            ["nmap", "-sn", "-T4", cidr],
            capture_output=True, text=True, timeout=DISCOVERY_TIMEOUT_SECONDS,
        )
    except FileNotFoundError:
        return {"ok": False, "error": "nmap is not installed on this system (sudo apt install nmap)"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Discovery scan timed out after {DISCOVERY_TIMEOUT_SECONDS}s"}

    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or "nmap exited with an error"}

    hosts = []
    current = None
    for line in proc.stdout.splitlines():
        line = line.strip()
        m = re.match(r"^Nmap scan report for (?:(\S+) \()?(\d{1,3}(?:\.\d{1,3}){3})\)?$", line)
        if m:
            hostname, ip = m.groups()
            current = {"ip": ip, "hostname": hostname, "mac": None, "vendor": None}
            hosts.append(current)
            continue
        m2 = re.match(r"^MAC Address:\s+([0-9A-Fa-f:]+)\s*(?:\((.+)\))?", line)
        if m2 and current:
            current["mac"], current["vendor"] = m2.groups()

    return {"ok": True, "cidr": cidr, "hosts": hosts}


def run_port_scan(target: str) -> dict:
    """Service-version scan (-sV) of the ~100 most common ports (-F). Slower
    than a bare port scan but gives an actual service+version per open port,
    which is what makes this a *vulnerability* signal instead of just a
    list of open doors."""
    if not target:
        return {"ok": False, "error": "No target IP/hostname provided"}

    try:
        proc = subprocess.run(
            ["nmap", "-F", "-sV", "-T4", "-Pn", target],
            capture_output=True, text=True, timeout=NMAP_TIMEOUT_SECONDS,
        )
    except FileNotFoundError:
        return {"ok": False, "error": "nmap is not installed on this system (sudo apt install nmap)"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Scan timed out after {NMAP_TIMEOUT_SECONDS}s"}

    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or "nmap exited with an error"}

    ports = []
    for line in proc.stdout.splitlines():
        # e.g. "22/tcp open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.6"
        m = re.match(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$", line.strip())
        if m:
            port, proto, state, service, version = m.groups()
            ports.append({
                "port": int(port), "protocol": proto, "state": state,
                "service": service, "version": (version or "").strip() or None,
            })

    return {"ok": True, "target": target, "open_ports": ports}


def _is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local)
    except ValueError:
        return False


def check_ip_reputation(ip: str) -> dict:
    """Looks up an IP's abuse history via AbuseIPDB. Private/loopback IPs are
    skipped since reputation scoring has no meaning for internal addresses.
    This is the same function used for both owned assets and attacker IPs
    from alerts — reputation lookup is the same operation either way."""
    if not ip:
        return {"ok": False, "error": "No IP provided"}

    if not _is_public_ip(ip):
        return {
            "ok": True,
            "skipped": True,
            "reason": f"{ip} is a private/loopback address — reputation lookup only applies to public IPs.",
        }

    if not ABUSEIPDB_API_KEY:
        return {"ok": False, "error": "ABUSEIPDB_API_KEY not set in .env — reputation lookup is disabled"}

    try:
        resp = requests.get(
            ABUSEIPDB_URL,
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        return {
            "ok": True,
            "ip": ip,
            "abuse_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "is_whitelisted": data.get("isWhitelisted"),
        }
    except requests.RequestException as e:
        return {"ok": False, "error": f"AbuseIPDB request failed: {e}"}


def compute_risk_score(open_ports_count: int, alert_count_30d: int, abuse_score: int = None) -> dict:
    """Blends exposure (open ports), history (recent alerts against this
    host), and external reputation (if available) into one 0-100 score.
    Transparent, simple weighting — tune the caps as you get real data."""
    port_component = min(open_ports_count * 10, 40)
    alert_component = min(alert_count_30d * 5, 40)
    reputation_component = round((abuse_score or 0) / 5)  # 0-100 -> 0-20

    total = min(port_component + alert_component + reputation_component, 100)

    if total >= 80:
        tier = "critical"
    elif total >= 60:
        tier = "high"
    elif total >= 30:
        tier = "medium"
    else:
        tier = "low"

    return {
        "score": total,
        "tier": tier,
        "breakdown": {
            "open_ports": port_component,
            "recent_alerts": alert_component,
            "reputation": reputation_component,
        },
    }


def run_full_assessment(target: str, alert_count_30d: int = 0) -> dict:
    port_scan = run_port_scan(target)
    reputation = check_ip_reputation(target)

    open_ports_count = len(port_scan.get("open_ports", [])) if port_scan.get("ok") else 0
    abuse_score = reputation.get("abuse_score") if reputation.get("ok") and not reputation.get("skipped") else None

    risk = compute_risk_score(open_ports_count, alert_count_30d, abuse_score)

    return {"port_scan": port_scan, "reputation": reputation, "risk": risk}
