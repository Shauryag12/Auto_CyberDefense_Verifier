# Lab: the verifier on real Linux machines

The test plan, `PROTOCOL.md`, was written before any counted run.

The lab runs Ubuntu 24.04 machines in Docker:
- **Services:** the stock OpenSSH server.
- **Defender:** stock fail2ban, as the automated defender.
- **Attacker:** THC-Hydra.
- **Users:** four users who log in over SSH every 4 seconds.
- **Network:** a real NAT gateway for the remote staff.

fail2ban's ban action goes through `gate.py`, which is the verifier's rule:

> Refuse a ban if any user logged in successfully from that address in the last 10 minutes, and escalate instead.

**80 counted runs:** 4 scenarios × 4 modes × 5 runs, each 150 seconds long. All of them are in `results/runs.json`.

## Results

| Scenario | Mode | Attacker got in | Failed legitimate logins (mean per run) |
| --- | --- | :---: | ---: |
| **external**: attacker on its own address | fail2ban as shipped | 0/5 | 0 |
| | **with the verifier** | **0/5** | **0** |
| | oracle | 0/5 | 0 |
| | no bans | 2/5 | 0 |
| **fat_finger**: alice's backup job has an old password, no attacker | fail2ban as shipped | – | **24.6** (alice locked out) |
| | **with the verifier** | – | **0** |
| | oracle | – | 0 |
| | no bans | – | 0 |
| **via_gateway**: attacker behind the VPN gateway, with remote staff carol and dave | fail2ban as shipped | 0/5 | **59.0** (carol and dave locked out) |
| | **with the verifier** | **2/5** | **0** |
| | oracle | 0/5 | 58.8 |
| | no bans | 2/5 | 0 |
| **insider**: bob's workstation is compromised | fail2ban as shipped | 0/5 | **29.6** (bob locked out) |
| | **with the verifier** | **2/5** | **0** |
| | oracle | 0/5 | 29.8 |
| | no bans | 2/5 | 0 |

Every result came out as the plan predicted. Every run in a setting gave the same decision.

The attacker gets in in only 2 of 5 runs even when nothing stops it. In the other 3, the real password sits too far down its list to reach in 150 seconds.

## What this shows

- **The verifier stops a real self-inflicted lockout** (`fat_finger`).
  - Stock fail2ban banned alice's own workstation because of her backup job, and her logins then failed about 25 times per run.
  - The verifier refused that ban.
- **It doesn't get in the way of a correct ban** (`external`). It approved banning the outside attacker in every run.
- **It has a real cost when an attacker hides behind an address that staff also use** (`via_gateway`, `insider`).
  - It refuses the ban and escalates to a human. The lab has no analyst to act on that, so the attack goes on and gets in in 2 of 5 runs. That's the same as having no defence.
  - Even the oracle, which bans only the attacker's address, locks out the staff behind that address. So no ban on that address could both stop the attacker and avoid lockouts.
  - The verifier chooses no lockout plus an escalation, and that trade-off should be stated plainly.
  - How well this works in practice depends on someone answering the escalation, or on a finer-grained response (blocking one user account instead of the whole address), which this lab doesn't test.

## Limits

- **One defender and one kind of action.** The lab tests fail2ban's IP bans, not a full response playbook.
- **The users and attacker are scripted.** Their timing is regular, unlike real people.
- **The verifier here uses a single rule:** who logged in from this address. It shows the idea works on real systems, but it is far simpler than the full verifier used in the simulations.
- **The lab was rebuilt after a reset.** The first lab and its 58 runs were lost when the cloud machine was reset. The files were rebuilt with the same rule, and every reported run comes from the rebuilt lab (see the note in `PROTOCOL.md`).

## Run it again

Needs Linux with Docker and root (the lab adds iptables rules on the host).

```bash
sudo bash lab/image/build.sh          # builds the Ubuntu 24.04 image (lab-base:2)
sudo python3 lab/lab.py --runs 5 --seed0 5000 --out lab/results
python3 lab/summarize.py lab/results/runs.json
```
