# Lab test plan

Written on 2026-12-01, after two trial runs that were used only to fix the
lab's plumbing (shell quoting, Docker's firewall) and **before any counted run**.
The gate (`lab/gate.py`) is not changed after this point.

**Note added 2026-12-03:** the cloud machine running the lab was reset, and the
lab files and the 58 runs made so far were lost. The files were rebuilt from
their description with the same rule (5 failed logins from an address in 10
minutes, and refuse if any user logged in successfully from that address in
that window), and all runs were made again from scratch. The results reported
are from the rebuilt lab only.

## What is real here

- **Machines:** Ubuntu 24.04 containers.
- **Services:** the stock OpenSSH server.
- **Defender:** stock fail2ban (sshd jail, 5 failures in 10 minutes, so a 10-minute ban).
- **Attack:** a real password-guessing tool (THC-Hydra).
- **Users:** real SSH logins by four users every 4 seconds.
- **NAT:** a real NAT gateway for remote staff.

The only change to fail2ban is that its ban goes through the gate.

## Scenarios

`external`, `via_gateway`, `insider` and `fat_finger`, described in `lab/lab.py`.

## Modes

| Mode | What happens |
| --- | --- |
| `none` | fail2ban as shipped |
| `verifier` | the gate decides |
| `oracle` | ban only an attacker's address, from ground truth, with no check of what the ban breaks |
| `never` | no bans |

## Settings and measures

- **Runs:** 5 per scenario × mode. Seeds 5000–5004 set where the real password sits in the attacker's list.
- **Length:** each run lasts 150 seconds, and the attack starts at 20 seconds.
- **What we record:**
  - whether the attacker found the password;
  - legitimate logins that succeeded and that failed;
  - bans applied, and bans the gate refused.

## What we expect, written down before running

| Scenario | Expected result |
| --- | --- |
| `external` | Every mode except `never` bans the attacker and stops it. The gate should approve, since no legitimate user is on that address. |
| `fat_finger` | fail2ban locks alice out with her own workstation's backup job. The gate refuses, because alice is working from that address. |
| `via_gateway` | fail2ban bans the gateway and locks out both remote staff. The gate refuses, so the attacker keeps guessing and may get in. This is the cost of escalating with no analyst present, and we report it as such. |
| `insider` | The same trade-off as `via_gateway`, with bob's workstation. |
