"""Realistic network types for the experiment.

The first experiment used one template (a mid-size enterprise). Every result
came from variations of the same shape, so a fair question is whether the
verifier only works on networks that look like that one. This module adds
five more kinds of organisation, each built from what is typical for that
sector:

  small_office   a flat small-business network: one domain controller,
                 a file server, an accounting app, shared local admin
                 passwords, little redundancy and thin monitoring
  cloud_saas     a microservices company: an API gateway pool, services
                 running as replicas, a message queue and cache, a CI/CD
                 pipeline with deploy rights, and good service-level
                 monitoring but poor visibility of developer laptops
  hospital       an electronic health record (EHR) system, an HL7
                 integration engine every clinical system goes through,
                 imaging (PACS), and medical devices that can't run
                 security agents at all
  university     a large, loosely managed population of lab machines, a
                 learning-management system, a student information system,
                 single sign-on, and a research cluster
  manufacturing  an office (IT) side and a plant floor (OT) side joined by
                 a jump host: an ERP, a manufacturing execution system,
                 a historian, operator screens (HMIs) and controllers
                 (PLCs) that can't be monitored from the host

Plus the original `enterprise` template, unchanged, so the new results can
be compared with the first experiment.

All six share the same file format and the same monitoring rules
(tools/build_view.py), so the verifier code doesn't know or care which kind
of network it's looking at. Attack paths are abstract graph edges with a
kind (credential, exploit, local_secret, pipeline, undocumented), which
decides which monitoring tool could notice them; they say nothing about how
an attack is carried out.

Two things set the networks apart beyond their shape:

  maturity   how good the organisation's monitoring is on average. Small
             offices and universities are below a large enterprise;
             cloud companies with service-level tracing are above it.
  agentless  hosts that can't run a security agent (medical devices,
             controllers, printers, kiosks). Even when "well monitored",
             only network sensors see them, so their coverage stays low.
"""

import random

from experiment.generate import SOURCES, generate as generate_enterprise


ARCHETYPES = ("enterprise", "small_office", "cloud_saas", "hospital", "university", "manufacturing")


class NetBuilder:
    """Small helper so each network type reads like a description of the
    organisation rather than a pile of dictionaries."""

    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.hosts, self.deps, self.attacks = [], [], []
        self.roles, self.agentless = {}, set()

    # --- building -----------------------------------------------------
    def host(self, hid, htype, crit, role, ad=True, agent=True):
        rec = {"id": hid, "type": htype, "criticality": crit}
        if ad and agent:
            rec["ad_joined"] = True
        self.hosts.append(rec)
        self.roles[hid] = role
        if not agent:
            self.agentless.add(hid)
        return hid

    def pool(self, prefix, lo, hi, htype, crit, role, **kw):
        n = self.rng.randint(lo, hi)
        return [self.host(f"{prefix}_{i}", htype, crit, role, **kw) for i in range(1, n + 1)]

    def needs(self, service, *targets, freq="continuous", documented=True):
        for t in targets:
            entry = {"service": service, "needs": [t]}
            if freq != "continuous":
                entry["frequency"] = freq
            if not documented:
                entry["documented"] = False
            self.deps.append(entry)

    def needs_one_of(self, service, pool, freq="continuous"):
        entry = {"service": service, "needs_one_of": list(pool)}
        if freq != "continuous":
            entry["frequency"] = freq
        self.deps.append(entry)

    def atk(self, u, v, kind, p=1.0):
        if u != v and self.rng.random() < p:
            if not any(a["from"] == u and a["to"] == v for a in self.attacks):
                self.attacks.append({"from": u, "to": v, "kind": kind})

    def pick(self, seq):
        return self.rng.choice(list(seq))

    # --- finishing ----------------------------------------------------
    def finish(self, start, target, protected, maturity, visibility):
        truth = {
            "hosts": self.hosts,
            "dependencies": self.deps,
            "attack_paths": self.attacks,
            "attacker_start": start,
            "attack_target": target,
        }
        obs = monitoring(self.rng, self.hosts, self.roles, self.agentless,
                         visibility + maturity)
        return truth, obs, make_policy(protected)


# ---------------------------------------------------------------------------
# Monitoring (shared by the new network types)
# ---------------------------------------------------------------------------

ROLE_BONUS = {
    # Teams watch what they're judged on: data and core infrastructure most,
    # customer-facing services next, ordinary endpoints least.
    "data": 0.15, "infra": 0.15, "app": 0.1, "web": 0.1, "biz": 0.1,
    "server": 0.0, "ws": -0.2, "rare": -0.1, "device": 0.0, "lab": -0.3,
}


def monitoring(rng, hosts, roles, agentless, visibility):
    host_obs = {}
    for rec in hosts:
        hid, role = rec["id"], roles[rec["id"]]
        p_well = min(0.98, max(0.02, visibility + ROLE_BONUS.get(role, 0.0)))
        well = rng.random() < p_well

        if role == "rare":
            # Hosts that run monthly or weekly jobs keep short logs whatever
            # else is true, which is why their slow work stays invisible.
            history = rng.choice([7, 14])
        elif well:
            history = 90
        else:
            history = rng.choice([7, 14, 30])

        if hid in agentless:
            # No agent can be installed, so only network sensors see the
            # host. Well-placed sensors get a usable picture; nothing more.
            cov = rng.uniform(0.55, 0.70) if well else rng.uniform(0.15, 0.40)
            entry = {"coverage": round(cov, 2), "history_days": history,
                     "last_scanned_days": rng.choice([3, 7] if well else [30, 60, 90])}
        elif well:
            entry = {"coverage": round(rng.uniform(0.90, 0.97), 2), "history_days": history,
                     "last_scanned_days": rng.choice([1, 2, 3])}
            if role in ("web", "app", "data", "server", "biz", "infra"):
                entry["apm"] = role in ("web", "app", "data", "biz", "infra")
                entry["edr"] = role in ("web", "app", "data", "server")
        else:
            entry = {"coverage": round(rng.uniform(0.20, 0.50), 2), "history_days": history,
                     "last_scanned_days": rng.choice([20, 30, 45, 60])}
        host_obs[hid] = entry

    return {"sources": dict(SOURCES), "rare_cycle_days": 30, "half_life_days": 30,
            "hosts": host_obs}


def make_policy(protected):
    return {
        "protected_hosts": list(protected),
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


# ---------------------------------------------------------------------------
# The network types
# ---------------------------------------------------------------------------

def small_office(seed, visibility):
    b = NetBuilder(seed)
    dc = b.host("dc", "authentication", "critical", "infra")
    dns = b.host("dns", "dns", "critical", "infra")
    files = b.host("file_server", "server", "high", "server")
    acct = b.host("accounting_app", "app_server", "high", "app")
    acct_db = b.host("accounting_db", "database", "critical", "data")
    nas = b.host("nas_backup", "server", "medium", "server", ad=False)
    mail = b.host("mail_relay", "server", "medium", "server")
    printer = b.host("printer", "printer", "low", "device", agent=False)
    pos = b.pool("pos", 1, 3, "pos_terminal", "medium", "device", agent=False)
    ws = b.pool("ws", 5, 9, "workstation", "low", "ws")
    owner = b.host("ws_owner", "workstation", "medium", "rare")

    invoicing = b.host("invoicing", "business_service", "critical", "biz")
    payroll = b.host("payroll_run", "business_service", "critical", "rare")

    b.needs(invoicing, acct)
    b.needs(acct, acct_db, dc)
    b.needs(files, dc)
    b.needs(dc, dns)
    b.needs(mail, dns)
    for t in pos:
        b.needs(t, acct)
    b.needs(nas, files, acct_db, freq="daily")
    b.needs(payroll, acct, freq="monthly")
    b.needs(payroll, owner, freq="monthly", documented=False)

    start = ws[0]
    # Flat network with a shared local admin password: once on one PC, the
    # attacker can usually reach the others and the file server.
    for w in ws[1:] + [owner]:
        b.atk(start, w, "credential", p=0.6)
    for w in ws:
        b.atk(w, files, "credential", p=0.5)
    b.atk(start, files, "credential")
    b.atk(b.pick(ws), dc, "credential", p=0.5)
    b.atk(owner, acct, "credential")
    b.atk(acct, acct_db, "local_secret")
    b.atk(dc, acct_db, "credential")
    b.atk(files, nas, "exploit")
    b.atk(nas, acct_db, "local_secret")
    b.atk(start, printer, "exploit", p=0.7)
    b.atk(printer, files, "undocumented", p=0.5)
    for t in pos:
        b.atk(t, acct, "undocumented", p=0.3)
        b.atk(start, t, "exploit", p=0.3)

    return b.finish(start, acct_db, [dc, dns, acct_db], maturity=-0.2, visibility=visibility)


SERVICE_NAMES = ["users", "orders", "payments", "catalog", "search",
                 "notifications", "inventory", "reviews"]


def cloud_saas(seed, visibility):
    b = NetBuilder(seed)
    dns = b.host("dns", "dns", "critical", "infra")
    k8s = b.host("k8s_control", "orchestrator", "critical", "infra")
    secrets = b.host("secrets_manager", "secrets", "critical", "infra")
    gw = b.pool("gateway", 2, 3, "web_server", "high", "web")
    mq = b.pool("queue", 2, 3, "message_queue", "high", "infra")
    cache = b.pool("cache", 2, 2, "cache", "medium", "infra")
    cust_db = b.host("customer_db", "database", "critical", "data")
    order_db = b.host("orders_db", "database", "critical", "data")
    warehouse = b.host("data_warehouse", "database", "high", "rare")
    git = b.host("git_server", "devops", "high", "server")
    ci = b.host("ci_runner", "devops", "high", "rare")
    obs = b.host("observability", "server", "medium", "server")
    devs = b.pool("dev", 3, 6, "workstation", "low", "ws")

    n_svc = b.rng.randint(5, 8)
    names = b.rng.sample(SERVICE_NAMES, n_svc)
    if "users" not in names:
        names[0] = "users"
    svc = {}
    for name in names:
        svc[name] = b.pool(f"svc_{name}", 2, 3, "app_server", "high", "app")

    web_app = b.host("web_app", "business_service", "critical", "biz")
    mobile = b.host("mobile_api", "business_service", "critical", "biz")
    billing = b.host("billing_job", "business_service", "critical", "rare")
    analytics = b.host("analytics_etl", "business_service", "high", "rare")

    b.needs_one_of(web_app, gw)
    b.needs_one_of(mobile, gw)
    for g in gw:
        b.needs(g, dns)
        for name in names[: max(2, n_svc // 2)]:   # the gateway fronts the public services
            b.needs_one_of(g, svc[name])
    order = list(names)
    for i, name in enumerate(order):
        for rep in svc[name]:
            b.needs(rep, dns)
            if b.rng.random() < 0.6:
                b.needs_one_of(rep, mq)
            if b.rng.random() < 0.4:
                b.needs_one_of(rep, cache)
            b.needs(rep, cust_db if name in ("users", "payments") else order_db)
        # Services call a couple of others, always "earlier" ones so there
        # are no call loops.
        for other in b.rng.sample(order[:i], min(len(order[:i]), b.rng.randint(0, 2))):
            for rep in svc[name]:
                b.needs_one_of(rep, svc[other])
    b.needs(k8s, dns)
    b.needs(ci, git, secrets, k8s, freq="daily")
    b.needs(billing, cust_db, order_db, freq="monthly")
    b.needs(billing, b.pick(devs), freq="monthly", documented=False)
    b.needs(analytics, warehouse, order_db, freq="weekly")

    start = devs[0]
    for d in devs[1:]:
        b.atk(start, d, "credential", p=0.3)
    for d in devs:
        b.atk(d, git, "credential", p=0.6)
    b.atk(start, git, "credential")
    b.atk(git, ci, "pipeline")
    b.atk(ci, secrets, "local_secret")
    b.atk(ci, k8s, "credential")
    for name in names:
        b.atk(k8s, b.pick(svc[name]), "pipeline", p=0.5)
    b.atk(secrets, cust_db, "credential")
    b.atk(secrets, order_db, "credential")
    for g in gw:
        b.atk(g, b.pick(svc[b.pick(names)]), "exploit", p=0.5)
    for name in names:
        db = cust_db if name in ("users", "payments") else order_db
        for rep in svc[name]:
            b.atk(rep, db, "local_secret", p=0.7)
    b.atk(order_db, warehouse, "pipeline", p=0.5)
    b.atk(warehouse, cust_db, "undocumented", p=0.5)
    b.atk(start, obs, "credential", p=0.5)
    b.atk(obs, k8s, "undocumented", p=0.4)

    return b.finish(start, cust_db, [dns, k8s, secrets, cust_db], maturity=0.05,
                    visibility=visibility)


def hospital(seed, visibility):
    b = NetBuilder(seed)
    dc = b.host("dc", "authentication", "critical", "infra")
    dns = b.host("dns", "dns", "critical", "infra")
    ehr = b.pool("ehr_app", 2, 3, "app_server", "critical", "app")
    ehr_db = b.host("ehr_db", "database", "critical", "data")
    hl7 = b.host("hl7_engine", "integration", "critical", "infra")
    lab = b.host("lab_system", "app_server", "high", "app")
    pharmacy = b.host("pharmacy_system", "app_server", "critical", "app")
    pacs = b.host("pacs", "imaging_server", "high", "server")
    pacs_store = b.host("pacs_storage", "storage", "high", "server")
    billing = b.host("billing_system", "app_server", "high", "app")
    dev_gw = b.host("device_gateway", "server", "high", "server")
    vendor = b.host("vendor_remote", "server", "medium", "rare", ad=False)
    pumps = b.pool("pump", 3, 6, "medical_device", "high", "device", agent=False)
    modalities = b.pool("modality", 1, 3, "medical_device", "high", "device", agent=False)
    nurses = b.pool("nurse_ws", 3, 6, "workstation", "low", "ws")
    doctors = b.pool("doctor_ws", 2, 4, "workstation", "medium", "ws")
    billing_ws = b.host("billing_ws", "workstation", "medium", "rare")

    care = b.host("patient_care", "business_service", "critical", "biz")
    reads = b.host("imaging_reads", "business_service", "high", "biz")
    claims = b.host("claims_export", "business_service", "critical", "rare")

    b.needs_one_of(care, ehr)
    b.needs(care, lab, pharmacy)
    b.needs(reads, pacs)
    for e in ehr:
        b.needs(e, ehr_db, dc)
    b.needs(lab, hl7)
    b.needs(pharmacy, hl7, ehr_db)
    b.needs(hl7, dns)
    b.needs(pacs, pacs_store, hl7)
    for m in modalities:
        b.needs(m, pacs)
    b.needs(dev_gw, hl7)
    for p in pumps:
        b.needs(p, dev_gw)
    b.needs(dc, dns)
    b.needs(billing, ehr_db)
    b.needs(claims, billing, freq="monthly")
    b.needs(claims, billing_ws, freq="monthly", documented=False)

    start = nurses[0]
    for w in nurses[1:] + doctors:
        b.atk(start, w, "credential", p=0.5)
    for w in nurses + doctors:
        b.atk(w, b.pick(ehr), "credential", p=0.4)
    b.atk(start, b.pick(ehr), "credential")
    for e in ehr:
        b.atk(e, ehr_db, "local_secret")
    b.atk(start, dev_gw, "exploit", p=0.5)   # clinical networks are often flat
    for p in pumps:
        b.atk(dev_gw, p, "exploit", p=0.5)
    for m in modalities:
        b.atk(m, pacs, "undocumented")       # vendor default access
        b.atk(vendor, m, "undocumented")
    b.atk(b.pick(doctors), pacs, "credential")
    b.atk(pacs, hl7, "credential")
    b.atk(hl7, ehr_db, "credential")
    b.atk(billing_ws, billing, "credential")
    b.atk(start, billing_ws, "credential", p=0.4)
    b.atk(billing, ehr_db, "local_secret")
    b.atk(b.pick(doctors), dc, "credential", p=0.3)
    b.atk(dc, ehr_db, "credential")

    return b.finish(start, ehr_db, [dc, dns, ehr_db, hl7], maturity=-0.1, visibility=visibility)


def university(seed, visibility):
    b = NetBuilder(seed)
    sso = b.host("sso", "authentication", "critical", "infra")
    dns = b.host("dns", "dns", "critical", "infra")
    lms_web = b.pool("lms_web", 2, 3, "web_server", "medium", "web")
    lms_app = b.pool("lms_app", 1, 2, "app_server", "high", "app")
    lms_db = b.host("lms_db", "database", "high", "data")
    sis = b.host("sis_app", "app_server", "critical", "app")
    sis_db = b.host("sis_db", "database", "critical", "data")
    mail = b.host("mail_relay", "server", "medium", "server")
    head = b.host("research_head", "server", "high", "server", ad=False)
    nodes = b.pool("research_node", 2, 4, "server", "low", "server", ad=False)
    storage = b.host("research_storage", "storage", "high", "server", ad=False)
    labs = b.pool("lab_pc", 5, 10, "workstation", "low", "lab", ad=False)
    faculty = b.pool("faculty_ws", 2, 4, "workstation", "medium", "ws")
    registrar = b.host("registrar_ws", "workstation", "medium", "rare")
    kiosks = b.pool("kiosk", 1, 3, "kiosk", "low", "device", agent=False)

    course = b.host("course_site", "business_service", "high", "biz")
    registration = b.host("registration", "business_service", "critical", "biz")
    grades = b.host("grades_export", "business_service", "critical", "rare")

    b.needs_one_of(course, lms_web)
    for w in lms_web:
        b.needs_one_of(w, lms_app)
        b.needs(w, dns)
    for a in lms_app:
        b.needs(a, lms_db, sso)
    b.needs(registration, sis)
    b.needs(sis, sis_db, sso)
    b.needs(sso, dns)
    b.needs(mail, dns)
    for n in nodes:
        b.needs(n, head, storage)
    for k in kiosks:
        b.needs(k, sis)
    b.needs(grades, sis, lms_db, freq="monthly")
    b.needs(grades, registrar, freq="monthly", documented=False)

    start = labs[0]
    # Lab machines are re-imaged from one master, so they share local credentials.
    for l in labs[1:]:
        b.atk(start, l, "credential", p=0.7)
    for l in labs:
        b.atk(l, head, "credential", p=0.3)
        b.atk(l, b.pick(faculty), "credential", p=0.15)
    b.atk(start, head, "credential")
    for n in nodes:
        b.atk(head, n, "pipeline")
    b.atk(head, storage, "local_secret")
    b.atk(storage, sis_db, "undocumented", p=0.4)
    for f in faculty:
        b.atk(f, b.pick(lms_app), "credential")
        b.atk(f, sso, "exploit", p=0.2)
    for w in lms_web:
        b.atk(w, b.pick(lms_app), "exploit")
    b.atk(start, b.pick(lms_web), "exploit", p=0.5)
    for a in lms_app:
        b.atk(a, lms_db, "local_secret")
    b.atk(lms_db, sis_db, "undocumented", p=0.5)
    b.atk(sso, sis_db, "credential")
    b.atk(registrar, sis, "credential")
    b.atk(b.pick(faculty), registrar, "credential", p=0.5)
    b.atk(sis, sis_db, "local_secret")
    for k in kiosks:
        b.atk(start, k, "exploit", p=0.3)
        b.atk(k, sis, "undocumented", p=0.3)

    # Every network in the experiment has a live threat: if the random edges
    # left no way through, the old LMS database link is the one that exists.
    if not _reachable(b.attacks, start, sis_db):
        b.atk(lms_db, sis_db, "undocumented")
        if not _reachable(b.attacks, start, sis_db):
            b.atk(start, b.pick(lms_web), "exploit")
    return b.finish(start, sis_db, [sso, dns, sis_db], maturity=-0.1, visibility=visibility)


def _reachable(attacks, start, target):
    seen, todo = {start}, [start]
    while todo:
        u = todo.pop()
        for a in attacks:
            if a["from"] == u and a["to"] not in seen:
                seen.add(a["to"])
                todo.append(a["to"])
    return target in seen


def manufacturing(seed, visibility):
    b = NetBuilder(seed)
    dc = b.host("dc", "authentication", "critical", "infra")
    dns = b.host("dns", "dns", "critical", "infra")
    erp = b.host("erp_app", "app_server", "critical", "app")
    erp_db = b.host("erp_db", "database", "critical", "data")
    mes = b.host("mes", "app_server", "high", "app")
    historian = b.host("historian", "database", "high", "data", ad=False)
    jump = b.host("jump_host", "server", "high", "server")
    eng = b.pool("eng_ws", 1, 2, "workstation", "high", "rare")
    hmis = b.pool("hmi", 2, 3, "hmi", "high", "device", agent=False)
    plcs = b.pool("plc", 3, 6, "controller", "high", "device", agent=False)
    office = b.pool("office_ws", 3, 6, "workstation", "low", "ws")
    file_srv = b.host("file_server", "server", "medium", "server")

    line = b.host("production_line", "business_service", "critical", "biz")
    fulfil = b.host("order_fulfillment", "business_service", "critical", "biz")
    quality = b.host("quality_report", "business_service", "high", "rare")

    b.needs(line, *plcs)
    b.needs_one_of(line, hmis)
    for h in hmis:
        b.needs(h, *plcs)
    b.needs(fulfil, erp, mes)
    b.needs(erp, erp_db, dc)
    b.needs(mes, erp_db, historian)
    b.needs(dc, dns)
    b.needs(file_srv, dc)
    b.needs(quality, historian, mes, freq="weekly")
    b.needs(quality, eng[0], freq="weekly", documented=False)

    start = office[0]
    for w in office[1:]:
        b.atk(start, w, "credential", p=0.5)
    for w in office:
        b.atk(w, file_srv, "credential", p=0.5)
        b.atk(w, erp, "credential", p=0.3)
    b.atk(start, erp, "credential")
    b.atk(erp, erp_db, "local_secret")
    b.atk(mes, erp_db, "credential")
    if b.rng.random() < 0.7:
        b.atk(b.pick(office), jump, "credential")
    else:
        b.atk(file_srv, jump, "undocumented")   # the "temporary" share nobody removed
    for e in eng:
        b.atk(jump, e, "credential")
        for p in plcs:
            b.atk(e, p, "pipeline", p=0.6)
        for h in hmis:
            b.atk(e, h, "exploit", p=0.5)
    for h in hmis:
        b.atk(h, b.pick(plcs), "exploit")
    b.atk(jump, historian, "exploit")
    b.atk(historian, mes, "undocumented", p=0.6)
    b.atk(b.pick(office), dc, "credential", p=0.3)
    b.atk(dc, erp_db, "credential")

    return b.finish(start, erp_db, [dc, dns, erp_db], maturity=-0.05, visibility=visibility)


def enterprise(seed, visibility):
    from experiment.generate import policies
    truth, obs = generate_enterprise(seed=seed, visibility=visibility)
    return truth, obs, policies()


BUILDERS = {
    "enterprise": enterprise,
    "small_office": small_office,
    "cloud_saas": cloud_saas,
    "hospital": hospital,
    "university": university,
    "manufacturing": manufacturing,
}


def build_network(archetype, seed, visibility=1.0):
    """Return (truth, observability, policy) for one network of this type."""
    return BUILDERS[archetype](seed, visibility)
