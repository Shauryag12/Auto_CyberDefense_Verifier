"""Generate random but realistic enterprise networks for the experiment.

A single hand-built network can be arranged to flatter the verifier. The
experiment answers "does it hold up in general?", so we need many networks
that differ in size, shape and how well they're monitored, built by a rule
rather than by hand.

Every generated network keeps the structure real networks have:

  * a redundant web tier and app tier (so "isolate one of several" is safe),
  * shared infrastructure everything leans on (auth, DNS),
  * customer-facing business services at the top of dependency chains,
  * rare batch jobs (payroll, reporting) that run weekly or monthly, which is
    exactly what short log-retention windows miss,
  * a mix of attack-edge kinds, so which edges a monitoring tool can see
    varies the way it does in practice.

Two independent knobs control how hard the verifier's job is:

  visibility   how much of the estate is well monitored (1.0 = almost all,
               lower = more blind spots). This is the realistic sweep: blind
               spots land on poorly-monitored hosts, which is the case the
               verifier was designed for.

  hidden_frac  (applied separately, in run_experiment) drops a fraction of
               the verifier's observed relationships at random, regardless of
               monitoring. This is the adversarial sweep: things go missing on
               well-monitored hosts too, which is the case the verifier was
               NOT designed for and the one a reviewer will push on.
"""

import random


SOURCES = {
    "active_probe": 0.99, "service_map": 0.92, "flow_logs": 0.90,
    "edr": 0.90, "identity_graph": 0.88, "vuln_scanner": 0.85,
    "security_review": 0.75, "cmdb": 0.60,
}


def generate(seed, visibility=1.0):
    """Return (truth, observability) dicts for one random network."""
    rng = random.Random(seed)

    hosts = []          # truth host records
    deps = []           # truth dependencies
    attacks = []        # truth attack edges
    roles = {}          # host id -> coarse role, used for monitoring + flags

    def host(hid, htype, crit, role, ad=False):
        rec = {"id": hid, "type": htype, "criticality": crit}
        if ad:
            rec["ad_joined"] = True
        hosts.append(rec)
        roles[hid] = role
        return hid

    # --- core service chain, with redundant tiers -------------------------
    n_web = rng.choice([2, 3])
    n_app = rng.choice([2, 3])
    web = [host(f"web_{i}", "web_server", "medium", "web", ad=True) for i in range(1, n_web + 1)]
    app = [host(f"app_{i}", "app_server", "high", "app", ad=True) for i in range(1, n_app + 1)]

    db_primary = host("db_primary", "database", "critical", "data", ad=True)
    db_replica = host("db_replica", "database", "high", "data", ad=True)
    db_users = host("db_users", "database", "critical", "data")
    auth = host("auth", "authentication", "critical", "infra")
    dns = host("dns", "dns", "critical", "infra")

    storefront = host("storefront", "business_service", "critical", "biz")
    checkout = host("checkout", "business_service", "critical", "biz")

    # --- support + devops servers ----------------------------------------
    bastion = host("bastion", "server", "medium", "server", ad=True)
    file_server = host("file_server", "server", "medium", "server", ad=True)
    backup = host("backup_server", "server", "high", "server", ad=True)
    erp = host("legacy_erp", "server", "high", "rare", ad=True)
    git = host("git_server", "devops", "high", "server", ad=True)
    ci = host("ci_runner", "devops", "high", "rare")
    vault = host("vault", "secrets", "critical", "infra")

    # --- workstations -----------------------------------------------------
    n_ws = rng.choice([3, 4, 5])
    ws = [host(f"ws_{i}", "workstation", "low", "ws", ad=(i != 1))
          for i in range(n_ws)]
    ws_finance = host("ws_finance", "workstation", "medium", "rare", ad=True)
    attacker_start = ws[0]

    # --- dependencies (A needs B) ----------------------------------------
    deps.append({"service": storefront, "needs_one_of": web})
    deps.append({"service": storefront, "needs_one_of": [dns]})
    for w in web:
        deps.append({"service": w, "needs_one_of": app})
        deps.append({"service": w, "needs": [dns]})
    for a in app:
        deps.append({"service": a, "needs": [db_primary]})
        deps.append({"service": a, "needs": [auth]})
    deps.append({"service": checkout, "needs": [storefront]})
    deps.append({"service": checkout, "needs": [db_primary]})
    deps.append({"service": "svc_users_link", "needs": [db_users]}) if False else None
    deps.append({"service": auth, "needs_one_of": [db_users]})
    deps.append({"service": vault, "needs_one_of": [dns]})
    deps.append({"service": backup, "needs": [db_replica], "frequency": "daily"})
    deps.append({"service": backup, "needs": [file_server], "frequency": "daily"})
    deps.append({"service": ci, "needs": [git], "frequency": "daily"})
    deps.append({"service": ci, "needs": [vault], "frequency": "daily"})
    deps.append({"service": erp, "needs": [file_server], "frequency": "weekly"})

    # Rare jobs: these are the realistic hidden dependencies. The monthly one
    # on a workstation is the classic "nobody documented it" case.
    payroll = host("payroll_export", "business_service", "critical", "rare")
    reporting = host("reporting_job", "business_service", "high", "rare")
    deps.append({"service": payroll, "needs": [erp], "frequency": "monthly"})
    deps.append({"service": payroll, "needs": [ws_finance], "frequency": "monthly",
                 "documented": False})
    deps.append({"service": reporting, "needs": [db_replica], "frequency": "weekly"})
    deps.append({"service": reporting, "needs": [erp], "frequency": "weekly"})

    # --- attack paths -----------------------------------------------------
    def atk(u, v, kind):
        attacks.append({"from": u, "to": v, "kind": kind})

    atk(attacker_start, bastion, "credential")
    for other in ws[1:]:
        if rng.random() < 0.5:
            atk(attacker_start, other, "credential")
    atk(ws_finance, erp, "credential")
    atk(ws_finance, file_server, "credential")
    if rng.random() < 0.6:
        atk(attacker_start, ws_finance, "credential")
    for w in web:
        atk(bastion, w, "credential")
        atk(w, rng.choice(app), "exploit")
        if rng.random() < 0.5:
            atk(w, auth, "credential")
    for a in app:
        atk(a, db_primary, "local_secret")
    atk(auth, db_primary, "credential")
    atk(file_server, backup, "credential")
    atk(backup, db_primary, "local_secret")
    # devops supply-chain route, partly unobservable
    atk(ws[min(1, n_ws - 1)], git, "local_secret")
    atk(git, ci, "pipeline")
    atk(ci, vault, "local_secret")
    atk(vault, db_primary, "pipeline")
    # the undocumented direct route nothing can see
    atk(erp, db_primary, "undocumented")
    if rng.random() < 0.5:
        atk(file_server, db_primary, "undocumented")

    truth = {
        "hosts": hosts,
        "dependencies": deps,
        "attack_paths": attacks,
        "attacker_start": attacker_start,
        "attack_target": db_primary,
    }

    obs = _monitoring(rng, hosts, roles, visibility)
    return truth, obs


def _monitoring(rng, hosts, roles, visibility):
    """Decide how well each host is monitored.

    A host is 'well monitored' with a probability tied to `visibility` and
    nudged by its role: core services are watched more closely than random
    workstations, and rare-job hosts keep short log history whatever else is
    true, which is why their monthly work stays invisible.
    """
    role_bonus = {"data": 0.15, "infra": 0.15, "app": 0.1, "web": 0.1, "biz": 0.1,
                  "server": 0.0, "ws": -0.2, "rare": -0.1}
    host_obs = {}
    for rec in hosts:
        hid = rec["id"]
        role = roles[hid]
        p_well = min(0.98, max(0.02, visibility + role_bonus.get(role, 0.0)))
        well = rng.random() < p_well

        if role == "rare":
            # Rare-job hosts: even when otherwise monitored, their history is
            # too short to have caught a monthly or weekly job.
            history = rng.choice([7, 14])
        elif well:
            history = 90
        else:
            history = rng.choice([7, 14, 30])

        if well:
            entry = {
                "coverage": round(rng.uniform(0.90, 0.97), 2),
                "history_days": history,
                "last_scanned_days": rng.choice([1, 2, 3]),
            }
            if role in ("web", "app", "data", "server", "biz", "infra"):
                entry["apm"] = role in ("web", "app", "data", "biz", "infra")
                entry["edr"] = role in ("web", "app", "data", "server")
        else:
            entry = {
                "coverage": round(rng.uniform(0.20, 0.50), 2),
                "history_days": history,
                "last_scanned_days": rng.choice([20, 30, 45, 60]),
            }
        host_obs[hid] = entry

    return {
        "sources": dict(SOURCES),
        "rare_cycle_days": 30,
        "half_life_days": 30,
        "hosts": host_obs,
    }


def policies():
    """The same policy for every generated network, so the rules aren't a
    variable in the experiment."""
    return {
        "protected_hosts": ["db_primary", "db_users", "auth", "dns", "vault"],
        "max_critical_services_affected": 0,
        "escalate_on_partial_mitigation": True,
        "uncertainty": {
            "known_edge_threshold": 0.7,
            "coverage_threshold": 0.7,
            "risk_levels": {
                "low": {"min_confidence": 0.60, "evidence_budget": 2},
                "medium": {"min_confidence": 0.75, "evidence_budget": 3},
                "high": {"min_confidence": 0.90, "evidence_budget": 4},
            },
        },
        "post_execution": {"rollback_on_unexpected_critical_outage": True},
    }
