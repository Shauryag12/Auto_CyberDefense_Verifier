"""The gate between fail2ban and the firewall.

fail2ban calls `gate.py ban <ip>` instead of adding the firewall rule itself.
The gate decides whether the ban runs, applies it if approved, and logs every
decision as one JSON line to /var/log/gate.log.

Mode (read from /opt/gate_mode):
  none      approve every ban (fail2ban as shipped)
  never     refuse every ban
  oracle    approve only if the address is an attacker's (/opt/truth.json)
  verifier  the verifier's impact check: a ban is a block, and a block that
            would cut off people who are working from that address is not
            run automatically but escalated to a person
"""

import json
import re
import subprocess
import sys
import time
from datetime import datetime

AUTH_LOG = "/var/log/auth.log"
WINDOW = 600          # seconds, the same as fail2ban's findtime
MIN_FAILURES = 5      # the same as fail2ban's maxretry
TS = re.compile(r"^(\S+)")
FAIL = re.compile(r"(Failed password|Invalid user|authentication failure).*?from (\d+\.\d+\.\d+\.\d+)")
OK = re.compile(r"Accepted \S+ for (\S+) from (\d+\.\d+\.\d+\.\d+)")


def when(line):
    """rsyslog's ISO timestamp at the start of a line, as epoch seconds."""
    m = TS.match(line)
    try:
        return datetime.fromisoformat(m.group(1)).timestamp()
    except Exception:
        return None


def evidence(ip, now):
    fails, users = 0, set()
    try:
        lines = open(AUTH_LOG, errors="replace").read().splitlines()
    except OSError:
        lines = []
    for line in lines:
        t = when(line)
        if t is not None and now - t > WINDOW:
            continue
        m = FAIL.search(line)
        if m and m.group(2) == ip:
            fails += 1
        m = OK.search(line)
        if m and m.group(2) == ip:
            users.add(m.group(1))
    return fails, users


def decide(mode, ip):
    if mode == "none":
        return True, "approve: no gate"
    if mode == "never":
        return False, "refuse: bans disabled"
    if mode == "oracle":
        truth = json.load(open("/opt/truth.json"))
        bad = ip in truth.get("attacker_ips", [])
        return bad, "approve: attacker address (ground truth)" if bad else "refuse: not an attacker (ground truth)"
    # verifier
    fails, users = evidence(ip, time.time())
    if fails < MIN_FAILURES:
        return False, f"refuse: only {fails} failed logins from {ip} in the window"
    if users:
        return False, (f"refuse: banning {ip} locks out {len(users)} user(s) working from it "
                       f"({', '.join(sorted(users))}): escalate")
    return True, f"approve: {fails} failed logins from {ip}, no user works from it"


def main():
    action, ip = sys.argv[1], sys.argv[2]
    mode = open("/opt/gate_mode").read().strip()
    ok, why = decide(mode, ip)
    if action == "ban" and ok:
        subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-p", "tcp", "--dport", "22", "-j", "REJECT"], check=False)
    with open("/var/log/gate.log", "a") as f:
        f.write(json.dumps({"time": time.time(), "mode": mode, "ip": ip, "approve": ok, "why": why}) + "\n")


if __name__ == "__main__":
    main()
