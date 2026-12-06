"""Score stage: assign P1/P2/P3 to each service from rules.yaml and cve_intel."""
from __future__ import annotations

import logging
import sqlite3
from collections import Counter

from .config import Rules

log = logging.getLogger(__name__)

ORDER = {"P1": 1, "P2": 2, "P3": 3}


def evaluate(service: sqlite3.Row | dict, cves: list[dict], rules: Rules) -> tuple[str, list[str]]:
    """Return (priority, reasons) for one service. First matching level wins."""
    pr = rules.priority
    unauth = bool(service["unauthenticated"])
    kev = [c["cve"] for c in cves if c.get("kev")]
    exploit = [c["cve"] for c in cves if (c.get("exploitdb") or 0) + (c.get("metasploit") or 0) > 0]
    epss_vals = [c["epss"] for c in cves if c.get("epss") is not None]
    cvss_vals = [c["cvss"] for c in cves if c.get("cvss") is not None]
    max_epss = max(epss_vals, default=None)
    max_cvss = max(cvss_vals, default=None)

    p1, p2 = pr.get("P1", {}), pr.get("P2", {})
    reasons: list[str] = []
    if p1.get("kev") and kev:
        reasons.append(f"CISA KEV: {', '.join(sorted(kev)[:5])}")
    if p1.get("exploit_and_unauthenticated") and unauth and exploit:
        reasons.append(f"public exploit on unauthenticated protocol: {', '.join(sorted(exploit)[:5])}")
    if reasons:
        return "P1", reasons

    if "epss_min" in p2 and max_epss is not None and max_epss >= float(p2["epss_min"]):
        reasons.append(f"EPSS {max_epss:.2f} >= {p2['epss_min']}")
    if "cvss_min" in p2 and max_cvss is not None and max_cvss >= float(p2["cvss_min"]):
        reasons.append(f"CVSS {max_cvss:.1f} >= {p2['cvss_min']}")
    if p2.get("unauthenticated_protocol") and unauth:
        reasons.append(f"unauthenticated control protocol exposed ({service['protocol']})")
    if reasons:
        return "P2", reasons

    if cves:
        reasons.append(f"{len(cves)} CVE(s) matched, below P1/P2 thresholds")
    reasons.append(f"ICS service exposed ({service['protocol']}, {service['confidence']} confidence)")
    return "P3", reasons


def score_run(con: sqlite3.Connection, rules: Rules, run_id: int, demote_decoys: bool = True) -> Counter:
    services = con.execute("SELECT * FROM services WHERE last_run_id=?", (run_id,)).fetchall()
    tally: Counter = Counter()
    for s in services:
        cves = [
            dict(r)
            for r in con.execute(
                "SELECT sc.cve, COALESCE(n.cvss, sc.cvss) AS cvss, ci.kev, ci.epss, ci.exploitdb, ci.metasploit "
                "FROM service_cves sc LEFT JOIN cve_intel ci ON ci.cve = sc.cve "
                "LEFT JOIN cve_nvd n ON n.cve = sc.cve "
                "WHERE sc.service_id=? AND COALESCE(sc.match, 'shodan') != 'product_only'",
                (s["id"],),
            )
        ]
        prio, reasons = evaluate(s, cves, rules)
        possible_kev = [
            r[0] for r in con.execute(
                "SELECT sc.cve FROM service_cves sc JOIN cve_intel ci ON ci.cve = sc.cve "
                "WHERE sc.service_id=? AND sc.match='product_only' AND ci.kev=1 ORDER BY sc.cve", (s["id"],))
        ]
        if possible_kev:  # shown to the analyst; not scored because the firmware could not be compared
            reasons.append(f"possible CISA KEV, version not compared: {', '.join(possible_kev[:5])}")
        if s["decoy"] and demote_decoys:
            reasons.insert(0, f"likely honeypot or sensor ({s['decoy']}); would otherwise be {prio}")
            prio = "P3"
        status = s["status"]
        old = s["priority"]
        if status == "unchanged" and old and ORDER[prio] < ORDER.get(old, 9):
            status = "escalated"  # same service, but new intelligence made it worse
        con.execute(
            "UPDATE services SET priority=?, reasons=?, status=? WHERE id=?",
            (prio, "; ".join(reasons), status, s["id"]),
        )
        tally[prio] += 1
    con.commit()
    log.info("Scored run %d: %s", run_id, ", ".join(f"{k}={tally[k]}" for k in ("P1", "P2", "P3")))
    return tally
