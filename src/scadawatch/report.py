"""Report stage: CSV of findings plus a Markdown summary grouped by network owner."""
from __future__ import annotations

import csv
import logging
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path

log = logging.getLogger(__name__)

COLUMNS = [
    "priority", "status", "ip", "port", "transport", "protocol", "confidence", "product", "version",
    "device_order", "firmware", "identity", "simulator", "hosting", "likely_decoy", "possible_cves",
    "org", "isp", "asn", "country", "city", "hostnames", "cve_count", "kev_cves", "max_epss",
    "max_cvss", "public_exploit_cves", "exploit_count", "poc_repos", "top_cves", "cwes", "vendor_advisories",
    "network_owner", "abuse_contact", "reasons", "first_seen", "last_seen",
]


def rows_for_run(con: sqlite3.Connection, run_id: int, only_actionable: bool = True) -> list[dict]:
    where = "s.last_run_id = ?"
    if only_actionable:
        where += " AND s.status IN ('new', 'changed', 'escalated')"
    services = con.execute(
        f"SELECT s.*, c.abuse_email, c.name AS net_name FROM services s LEFT JOIN contacts c ON c.id = s.contact_id "
        f"WHERE {where} "
        "ORDER BY s.priority, s.asn, s.ip, s.port", (run_id,)
    ).fetchall()
    out = []
    for s in services:
        cves = con.execute(
            "SELECT sc.cve, sc.match, COALESCE(n.cvss, sc.cvss) AS cvss, n.cwes, n.advisories, ci.kev, ci.epss, "
            "ci.exploitdb, ci.metasploit, (SELECT total FROM poc_fetch p WHERE p.cve = sc.cve) AS pocs "
            "FROM service_cves sc LEFT JOIN cve_intel ci ON ci.cve = sc.cve "
            "LEFT JOIN cve_nvd n ON n.cve = sc.cve WHERE sc.service_id=? "
            "ORDER BY ci.kev DESC, ci.epss DESC, COALESCE(n.cvss, sc.cvss) DESC", (s["id"],)
        ).fetchall()
        possible = [c["cve"] for c in cves if c["match"] == "product_only"]
        cves = [c for c in cves if c["match"] != "product_only"]
        epss = [c["epss"] for c in cves if c["epss"] is not None]
        cvss = [c["cvss"] for c in cves if c["cvss"] is not None]
        out.append({
            **{k: s[k] for k in (
                "priority", "status", "ip", "port", "transport", "protocol", "confidence", "product",
                "version", "org", "isp", "asn", "country", "city", "hostnames", "reasons",
                "first_seen", "last_seen",
            )},
            "cve_count": len(cves),
            "device_order": s["device_order"] or "",
            "firmware": s["firmware"] or "",
            "identity": s["identity"] or "",
            "simulator": "yes" if s["simulator"] else "",
            "hosting": s["hosting"] or "",
            "likely_decoy": s["decoy"] or "",
            "possible_cves": " ".join(possible),
            "kev_cves": " ".join(c["cve"] for c in cves if c["kev"]),
            "max_epss": f"{max(epss):.3f}" if epss else "",
            "max_cvss": f"{max(cvss):.1f}" if cvss else "",
            "public_exploit_cves": " ".join(
                c["cve"] for c in cves if (c["exploitdb"] or 0) + (c["metasploit"] or 0) > 0
            ),
            "top_cves": " ".join(c["cve"] for c in cves[:5]),
            "cwes": " ".join(sorted({cw for c in cves for cw in (c["cwes"] or "").split()})),
            "vendor_advisories": " ".join(
                dict.fromkeys(u for c in cves for u in (c["advisories"] or "").splitlines() if u)
            ),
            "exploit_count": sum((c["exploitdb"] or 0) + (c["metasploit"] or 0) for c in cves),
            "poc_repos": sum(c["pocs"] or 0 for c in cves),
            "network_owner": s["net_name"] or "",
            "abuse_contact": s["abuse_email"] or "",
        })
    return out


def write(con: sqlite3.Connection, run_id: int, out_dir: Path, only_actionable: bool = True) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = rows_for_run(con, run_id, only_actionable)
    tag = "actionable" if only_actionable else "all"
    csv_path = out_dir / f"run{run_id:05d}_{tag}.csv"
    md_path = out_dir / f"run{run_id:05d}_summary.md"

    # utf-8-sig so Excel on Windows opens Finnish characters correctly
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)

    run = con.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    all_rows = rows_for_run(con, run_id, only_actionable=False)
    prio = Counter(r["priority"] for r in all_rows)
    status = Counter(r["status"] for r in all_rows)
    proto = Counter(r["protocol"] for r in all_rows)
    by_owner: dict[tuple, Counter] = defaultdict(Counter)
    for r in rows:
        by_owner[(r["asn"] or "?", r["org"] or "?")][r["priority"]] += 1
    prev = con.execute(
        "SELECT MAX(id) AS id FROM runs WHERE id < ? AND finished IS NOT NULL", (run_id,)
    ).fetchone()["id"]
    gone = 0
    if prev is not None:  # seen in the previous run but not in this one
        gone = con.execute(
            "SELECT COUNT(*) AS n FROM services WHERE last_run_id = ?", (prev,)
        ).fetchone()["n"]
    kev = con.execute(
        "SELECT ci.cve, ci.kev_date_added, ci.kev_ransomware, COUNT(*) AS hosts FROM cve_intel ci "
        "JOIN service_cves sc ON sc.cve = ci.cve JOIN services s ON s.id = sc.service_id "
        "WHERE ci.kev = 1 AND s.last_run_id = ? GROUP BY ci.cve ORDER BY hosts DESC", (run_id,)
    ).fetchall()

    lines = [
        f"# scadawatch run {run_id}",
        "",
        f"- Scope: `{run['scope']}`",
        f"- Started: {run['started']}, finished: {run['finished']}",
        f"- Banners read: {run['banners']}, honeypots dropped: {run['honeypots'] or 0}, "
        f"ICS services: {run['services']}, credits estimated: {run['credits_est']}",
        f"- Priority: P1 {prio['P1']}, P2 {prio['P2']}, P3 {prio['P3']}",
        f"- Status: new {status['new']}, changed {status['changed']}, escalated {status['escalated']}, "
        f"unchanged {status['unchanged']}",
        f"- Not seen since the previous run (possibly fixed): {gone}",
        f"- Likely honeypots or sensors (scored P3): {run['decoys'] or 0} hosts",
        f"- Actionable rows in `{csv_path.name}`: {len(rows)}",
        "",
        "## By protocol",
        "",
        "| Protocol | Services |",
        "| --- | --: |",
        *[f"| {p} | {n} |" for p, n in proto.most_common()],
        "",
        "## Actionable findings by network owner",
        "",
        "| ASN | Organisation | P1 | P2 | P3 |",
        "| --- | --- | --: | --: | --: |",
        *[
            f"| {asn} | {org} | {c['P1']} | {c['P2']} | {c['P3']} |"
            for (asn, org), c in sorted(by_owner.items(), key=lambda kv: (-kv[1]["P1"], -kv[1]["P2"], -kv[1]["P3"]))
        ],
        "",
        "## CISA KEV vulnerabilities seen",
        "",
    ]
    if kev:
        lines += ["| CVE | Added to KEV | Ransomware use | Services |", "| --- | --- | --- | --: |"]
        lines += [
            f"| {k['cve']} | {k['kev_date_added']} | {'known' if k['kev_ransomware'] else ''} | {k['hosts']} |"
            for k in kev
        ]
    else:
        lines.append("None.")
    lines += [
        "",
        "---",
        "Passive data from Shodan; no host was contacted. EPSS data from FIRST (first.org/epss), "
        "KEV from CISA, CVSS/CWE from NIST NVD. Per-host detail: `scadawatch map`.",
        "",
    ]
    md_path.write_text("\n".join(lines), encoding="utf-8")
    log.info("Report: %s (%d rows), %s", csv_path, len(rows), md_path)
    return csv_path, md_path
