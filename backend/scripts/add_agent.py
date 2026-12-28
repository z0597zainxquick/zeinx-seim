"""Creates (or replaces) the key for one agent:  venv/bin/python scripts/add_agent.py WIN1"""
import json, os, re, secrets, subprocess, sys
from pathlib import Path

backend = Path(__file__).resolve().parent.parent
if len(sys.argv) != 2 or not re.fullmatch(r"[A-Za-z0-9-]{1,30}", sys.argv[1]):
    sys.exit("Usage: add_agent.py NAME   (letters, digits, '-', max 30)")
name = sys.argv[1]

keys_file = backend / "agents.json"
keys = json.loads(keys_file.read_text()) if keys_file.exists() else {}
keys[name] = secrets.token_hex(32)
keys_file.touch(mode=0o600)
keys_file.write_text(json.dumps(keys, indent=2))

env = backend / ".env"
text = env.read_text()
if not re.search(r"^AGENT_PORT=\d+", text, re.M):
    env.write_text(text.rstrip("\n") + "\nAGENT_PORT=8001\n")

ips = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
print(f"\nKali addresses: {', '.join(ips)}")
print("Restart ZEINX (start.sh), then run this on Windows (PowerShell as Administrator):\n")
print(f"powershell -ExecutionPolicy Bypass -File .\\zeinx-agent.ps1 -Server {ips[0] if ips else 'KALI_IP'} -Name {name} -Key {keys[name]}")
