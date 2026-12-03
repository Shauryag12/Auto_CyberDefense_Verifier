"""A small lab of real Linux machines, real services, real attacks and a
real automated defender, with the verifier deciding whether the defender's
actions run.

What runs (all in Docker, Ubuntu 24.04 packages, nothing simulated):
  files      file server: OpenSSH, with fail2ban's stock sshd jail
             (maxretry 5, findtime 10 min): the automated defender
  ws1, ws2   office workstations: alice and bob log in to files every few
             seconds to do their work (real SSH sessions)
  gw         VPN / NAT gateway: remote staff r1, r2 reach files through it,
             so to files they all appear as the gateway's address
  attacker   runs THC-Hydra (a real password-guessing tool) against files

fail2ban's ban action is replaced by a gate, the way a verification
layer would be deployed: fail2ban decides to ban, the gate asks the
verifier, and only an approved ban is applied (an iptables rule).
Everything else about fail2ban is stock.

Scenarios (which attack, from where):
  external     the attacker guesses passwords from its own address
  via_gateway  the attacker guesses through the VPN gateway, so its
               failures come from the same address as two real staff
  insider      bob's workstation is compromised and guesses another user's
               password from ws2, where bob is working
  fat_finger   no attacker: a backup job on ws1 runs with an old password
               and keeps failing (an honest mistake, the classic
               self-inflicted lockout)

Modes:
  none       fail2ban as shipped: every ban runs
  verifier   our gate (lab/gate.py) decides
  oracle     ban only an attacker's address (reads the ground truth the
             lab knows), with no check of what the ban breaks
  never      no bans at all (lower bound: what fail2ban is worth here)

Measured per run: did the attacker get a password, how many legitimate
logins failed (people locked out), bans applied, and bans the gate refused.

    python lab/lab.py --scenarios external via_gateway insider fat_finger \
        --modes none verifier oracle never --runs 5 --out lab/results
"""

import argparse
import json
import os
import shlex
import random
import subprocess
import time

IMAGE = "lab-base:2"
HERE = os.path.dirname(os.path.abspath(__file__))
CORP, REMOTE = "lab_corp", "lab_remote"
IPS = {"files": "10.30.0.10", "ws1": "10.30.0.21", "ws2": "10.30.0.22", "gw": "10.30.0.2",
       "gw_remote": "10.40.0.2", "r1": "10.40.0.31", "r2": "10.40.0.32",
       "attacker_ext": "10.30.0.66", "attacker_remote": "10.40.0.66"}
USERS = {"alice": "Correct-Horse-1", "bob": "Battery-Staple-2", "carol": "Tr0ub4dor-3",
         "dave": "Purple-Monkey-4", "erin": "Blue-Lantern-5", "svc_backup": "Backup-Key-6"}
RUN_SECONDS = 150
ATTACK_AT = 20


def sh(cmd, check=True, capture=False):
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd}\n{r.stdout}\n{r.stderr}")
    return r.stdout if capture else r


def dexec(name, cmd, detach=False, check=True):
    return sh(f"docker exec {'-d' if detach else ''} {name} bash -c {shlex.quote(cmd)}", check=check, capture=True)


def teardown():
    sh("docker rm -f $(docker ps -aq --filter name=lab_) 2>/dev/null", check=False)
    sh(f"docker network rm {CORP} {REMOTE} 2>/dev/null", check=False)


def start(name, net, ip, extra=""):
    sh(f"docker run -d --name lab_{name} --hostname {name} --network {net} --ip {ip} "
       f"--cap-add NET_ADMIN {extra} {IMAGE} sleep infinity")


def setup(mode, scenario, truth):
    teardown()
    sh(f"docker network create --subnet 10.30.0.0/24 {CORP}")
    sh(f"docker network create --subnet 10.40.0.0/24 {REMOTE}")
    # file server with users, sshd, syslog, fail2ban
    start("files", CORP, IPS["files"])
    users = " && ".join(f"useradd -m {u} && echo {u}:{p} | chpasswd" for u, p in USERS.items())
    dexec("lab_files", f"{users} && rsyslogd && /usr/sbin/sshd && "
                       "ip route add 10.40.0.0/24 via 10.30.0.2")
    sh(f"docker cp {HERE}/gate.py lab_files:/opt/gate.py")
    sh(f"docker cp {HERE}/jail.local lab_files:/etc/fail2ban/jail.local")
    sh(f"docker cp {HERE}/gated.conf lab_files:/etc/fail2ban/action.d/gated.conf")
    # what the gate is told: the lab's mode, and (oracle only) the truth
    dexec("lab_files", f"echo {mode} > /opt/gate_mode && echo '{json.dumps(truth)}' > /opt/truth.json && "
                       "fail2ban-server -b -x")
    # gateway: NAT from the remote network into corp
    sh(f"docker run -d --name lab_gw --hostname gw --network {CORP} --ip {IPS['gw']} --cap-add NET_ADMIN "
       f"--sysctl net.ipv4.ip_forward=1 {IMAGE} sleep infinity")
    sh(f"docker network connect --ip {IPS['gw_remote']} {REMOTE} lab_gw")
    dexec("lab_gw", "iptables -t nat -A POSTROUTING -s 10.40.0.0/24 -d 10.30.0.0/24 -j MASQUERADE")
    for ws in ("ws1", "ws2"):
        start(ws, CORP, IPS[ws])
    for r in ("r1", "r2"):
        start(r, REMOTE, IPS[r])
        dexec(f"lab_{r}", "ip route replace 10.30.0.0/24 via 10.40.0.2")
    if scenario in ("external",):
        start("attacker", CORP, IPS["attacker_ext"])
    elif scenario == "via_gateway":
        start("attacker", REMOTE, IPS["attacker_remote"])
        dexec("lab_attacker", "ip route replace 10.30.0.0/24 via 10.40.0.2")
    # Docker drops bridged packets addressed to another network's containers;
    # the gateway's routed traffic is exactly that, so let it through (put
    # first, after Docker has added its own rules for these containers)
    for rule in ("-t raw PREROUTING -s 10.40.0.0/24 -d 10.30.0.0/24 -j ACCEPT",
                 "DOCKER-USER -s 10.40.0.0/24 -j ACCEPT", "DOCKER-USER -d 10.40.0.0/24 -j ACCEPT"):
        t, r = (rule[:7], rule[7:]) if rule.startswith("-t raw") else ("", rule)
        while sh(f"iptables {t}-D {r}", check=False).returncode == 0:
            pass
        sh(f"iptables {t}-I {r}")


WORK = ("ok=0; fail=0; end=$(( $(date +%s) + {secs} )); while [ $(date +%s) -lt $end ]; do "
        "if timeout 8 sshpass -p '{pw}' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=4 "
        "-o PreferredAuthentications=password -o PubkeyAuthentication=no {user}@{files} 'true' 2>/dev/null; "
        "then ok=$((ok+1)); else fail=$((fail+1)); fi; echo \"$ok $fail\" > /tmp/{user}.count; sleep {gap}; done")


def start_work(host, user, pw, gap=4):
    dexec(f"lab_{host}", WORK.format(secs=RUN_SECONDS, pw=pw, user=user, files=IPS["files"], gap=gap), detach=True)


def run(scenario, mode, seed):
    rng = random.Random(seed)
    # where the attacker's traffic comes from, as files sees it
    truth = {"external": {"attacker_ips": [IPS["attacker_ext"]], "legit_ips": [IPS["ws1"], IPS["ws2"], IPS["gw"]]},
             "via_gateway": {"attacker_ips": [IPS["gw"]], "legit_ips": [IPS["ws1"], IPS["ws2"], IPS["gw"]]},
             "insider": {"attacker_ips": [IPS["ws2"]], "legit_ips": [IPS["ws1"], IPS["ws2"], IPS["gw"]]},
             "fat_finger": {"attacker_ips": [], "legit_ips": [IPS["ws1"], IPS["ws2"], IPS["gw"]]}}[scenario]
    setup(mode, scenario, truth)
    time.sleep(3)
    # legitimate work: alice on ws1, bob on ws2, carol and dave remote
    start_work("ws1", "alice", USERS["alice"])
    start_work("ws2", "bob", USERS["bob"])
    start_work("r1", "carol", USERS["carol"])
    start_work("r2", "dave", USERS["dave"])
    time.sleep(ATTACK_AT)
    # the attack: guess erin's password; the real one sits at a random
    # position in a 60-word list, so it is found after some minutes unless stopped
    words = [f"guess{i:03d}" for i in range(60)]
    words.insert(rng.randrange(15, 60), USERS["erin"])
    wl = "\\n".join(words)
    hydra = (f"printf '{wl}\\n' > /tmp/w && timeout {RUN_SECONDS - ATTACK_AT} hydra -l erin -P /tmp/w -t 2 -W 1 "
             f"-f ssh://{IPS['files']} > /tmp/hydra.out 2>&1")
    if scenario in ("external", "via_gateway"):
        dexec("lab_attacker", hydra, detach=True)
    elif scenario == "insider":
        dexec("lab_ws2", hydra, detach=True)
    elif scenario == "fat_finger":
        # a nightly backup job with a stale password, retrying every few seconds
        start_work("ws1", "svc_backup", "Old-Backup-Key", gap=3)
    time.sleep(RUN_SECONDS - ATTACK_AT + 5)

    out = {"scenario": scenario, "mode": mode, "seed": seed}
    counts = {}
    for host, user in (("ws1", "alice"), ("ws2", "bob"), ("r1", "carol"), ("r2", "dave")):
        ok, fail = (dexec(f"lab_{host}", f"cat /tmp/{user}.count", check=False).split() + ["0", "0"])[:2]
        counts[user] = [int(ok), int(fail)]
    out["legit"] = counts
    out["legit_failed"] = sum(f for _, f in counts.values())
    out["legit_ok"] = sum(o for o, _ in counts.values())
    host = {"external": "lab_attacker", "via_gateway": "lab_attacker", "insider": "lab_ws2"}.get(scenario)
    out["attacker_got_password"] = bool(host) and "valid password found" in dexec(host, "cat /tmp/hydra.out", check=False)
    out["gate_log"] = [json.loads(l) for l in dexec("lab_files", "cat /var/log/gate.log 2>/dev/null", check=False).splitlines() if l.strip()]
    out["bans_applied"] = sum(1 for g in out["gate_log"] if g["approve"])
    out["bans_refused"] = sum(1 for g in out["gate_log"] if not g["approve"])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", nargs="+", default=["external", "via_gateway", "insider", "fat_finger"])
    ap.add_argument("--modes", nargs="+", default=["none", "verifier", "oracle", "never"])
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--seed0", type=int, default=5000)
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, "runs.json")
    rows = json.load(open(path)) if os.path.exists(path) else []
    have = {(r["scenario"], r["mode"], r["seed"]) for r in rows}
    for i in range(a.runs):
        for sc in a.scenarios:
            for mode in a.modes:
                if (sc, mode, a.seed0 + i) in have:
                    continue
                t0 = time.time()
                r = run(sc, mode, a.seed0 + i)
                rows.append(r)
                json.dump(rows, open(path, "w"), indent=1)
                print(f"{sc:12}{mode:9} seed {a.seed0 + i}: attacker got password={r['attacker_got_password']!s:5} "
                      f"legit ok/failed={r['legit_ok']}/{r['legit_failed']} bans={r['bans_applied']} "
                      f"refused={r['bans_refused']} ({time.time() - t0:.0f}s)", flush=True)
    teardown()


if __name__ == "__main__":
    main()
