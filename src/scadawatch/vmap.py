"""Per-host vulnerability map: everything known about each exposed host, as JSON and HTML.

For every host (IP) in a run: network owner (RDAP), exposed ICS services and what each protocol
inherently allows, every matched CVE with CVSS vector in words, CWE, CISA KEV status, EPSS,
NVD description and vendor references, every known exploit (Exploit-DB, Metasploit, GitHub PoC
index), the CAPEC attack patterns linked to those weaknesses, and the MITRE ATT&CK for ICS
techniques the exposure makes available, each with the evidence behind it.

All Shodan-derived text is untrusted (banners are set by whoever runs the device), so every value
is HTML-escaped and only http(s) links are rendered.
"""
from __future__ import annotations

import html
import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from . import audit
from .config import Config
from .cwe import Catalog
from .threats import describe_vector, map_threats, vector_summary

log = logging.getLogger(__name__)

PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3}


# --------------------------------------------------------------------------- data

def _exploits(con: sqlite3.Connection, cve: str) -> dict:
    rows = con.execute(
        "SELECT * FROM exploits WHERE cve=? ORDER BY source, stars DESC, published DESC", (cve,)
    ).fetchall()
    out: dict = {"exploitdb": [], "metasploit": [], "github": []}
    for r in rows:
        e = {k: r[k] for k in ("ref", "title", "kind", "platform", "published", "url")}
        if r["source"] == "exploitdb":
            e["verified"] = bool(r["verified"])
        elif r["source"] == "metasploit":
            e["rank"] = r["rank"]
        elif r["source"] == "github":
            e["stars"] = r["stars"]
        out.setdefault(r["source"], []).append(e)
    total = con.execute("SELECT total FROM poc_fetch WHERE cve=?", (cve,)).fetchone()
    out["github_total"] = total[0] if total else None
    return out


def _cve_record(con: sqlite3.Connection, row: sqlite3.Row, catalog: Catalog) -> dict:
    cwes = (row["cwes"] or "").split()
    patterns: dict[str, dict] = {}
    for cw in cwes:
        for p in catalog.attack_patterns(cw):
            patterns.setdefault(p["id"], p)
    ex = _exploits(con, row["cve"])
    return {
        "cve": row["cve"],
        "source": row["source"] or "shodan",
        "match": row["match"] or "shodan",
        "matched_cpe": row["cpe"],
        "url": f"https://nvd.nist.gov/vuln/detail/{row['cve']}",
        "cvss": row["cvss"],
        "cvss_version": row["cvss_version"],
        "severity": row["severity"],
        "vector": row["vector"],
        "vector_summary": vector_summary(row["vector"]),
        "vector_detail": [{"metric": m, "value": v} for m, v in describe_vector(row["vector"])],
        "cwes": [{"id": c, "name": catalog.name(c)} for c in cwes],
        "description": row["description"] or "",
        "published": (row["published"] or "")[:10],
        "kev": {
            "date_added": row["kev_date_added"], "ransomware": bool(row["kev_ransomware"]),
            "name": row["kev_name"] or "",
        } if row["kev"] else None,
        "epss": row["epss"],
        "epss_percentile": row["epss_percentile"],
        "exploits": ex,
        "exploit_count": len(ex["exploitdb"]) + len(ex["metasploit"]),
        "poc_count": ex["github_total"] or len(ex["github"]),
        "references": [u for u in (row["advisories"] or "").splitlines() if u],
        "attack_patterns": list(patterns.values()),
    }


def build(cfg: Config, con: sqlite3.Connection, run_id: int, catalog: Catalog | None = None,
          only_ip: str | None = None) -> list[dict]:
    catalog = catalog or Catalog.load(cfg.feeds_dir)
    where, params = "s.last_run_id = ?", [run_id]
    if only_ip:
        where += " AND s.ip = ?"
        params.append(only_ip)
    services = con.execute(
        f"SELECT s.*, c.name AS net_name, c.handle AS net_handle, c.cidr AS net_cidr, c.country AS net_country, "
        f"c.abuse_email AS net_abuse, c.source AS net_registry FROM services s "
        f"LEFT JOIN contacts c ON c.id = s.contact_id WHERE {where} ORDER BY s.ip, s.port", params,
    ).fetchall()
    hosts: dict[str, dict] = {}
    for s in services:
        h = hosts.setdefault(s["ip"], {
            "ip": s["ip"], "hostnames": [], "org": s["org"], "isp": s["isp"], "asn": s["asn"],
            "country": s["country"], "city": s["city"], "owner": None, "services": [],
            "hosting": s["hosting"], "decoy": s["decoy"],
            "first_seen": s["first_seen"], "last_seen": s["last_seen"],
        })
        for hn in (s["hostnames"] or "").split(","):
            if hn and hn not in h["hostnames"]:
                h["hostnames"].append(hn)
        if s["net_registry"] and not h["owner"]:
            h["owner"] = {
                "network": s["net_name"], "handle": s["net_handle"], "cidr": s["net_cidr"],
                "country": s["net_country"], "abuse_contact": s["net_abuse"], "registry": s["net_registry"],
            }
        h["first_seen"] = min(h["first_seen"], s["first_seen"])
        h["last_seen"] = max(h["last_seen"], s["last_seen"])
        cve_rows = con.execute(
            "SELECT sc.cve, sc.source, sc.match, sc.cpe, COALESCE(n.cvss, sc.cvss) AS cvss, n.cvss_version, "
            "n.severity, n.vector, n.cwes, "
            "n.description, n.advisories, n.published, ci.kev, ci.kev_date_added, ci.kev_ransomware, ci.kev_name, "
            "ci.epss, ci.epss_percentile FROM service_cves sc LEFT JOIN cve_nvd n ON n.cve = sc.cve "
            "LEFT JOIN cve_intel ci ON ci.cve = sc.cve WHERE sc.service_id = ? "
            "ORDER BY (sc.match = 'product_only'), ci.kev DESC, COALESCE(n.cvss, sc.cvss) DESC, ci.epss DESC",
            (s["id"],)
        ).fetchall()
        proto = cfg.rules.protocol(s["protocol"])
        h["services"].append({
            "port": s["port"], "transport": s["transport"], "protocol": s["protocol"],
            "confidence": s["confidence"], "unauthenticated": bool(s["unauthenticated"]),
            "protocol_notes": proto.notes if proto else "", "product": s["product"], "version": s["version"],
            "device": {
                "vendor": s["device_vendor"], "model": s["device_model"], "order_number": s["device_order"],
                "firmware": s["firmware"], "identity": s["identity"], "simulator": bool(s["simulator"]),
            },
            "priority": s["priority"], "reasons": s["reasons"], "status": s["status"],
            "shodan_seen": s["shodan_ts"], "first_seen": s["first_seen"],
            "cves": [_cve_record(con, r, catalog) for r in cve_rows],
        })

    out = []
    for h in hosts.values():
        cves = [c for s in h["services"] for c in s["cves"]]
        possible = {c["cve"] for c in cves if c["match"] == "product_only"}
        uniq = {c["cve"]: c for c in cves if c["match"] != "product_only"}
        h["priority"] = min((s["priority"] or "P3" for s in h["services"]), key=lambda p: PRIORITY_ORDER.get(p, 9))
        cvss = [c["cvss"] for c in uniq.values() if c["cvss"] is not None]
        epss = [c["epss"] for c in uniq.values() if c["epss"] is not None]
        h["summary"] = {
            "services": len(h["services"]),
            "protocols": sorted({s["protocol"] for s in h["services"]}),
            "unauthenticated_services": sum(1 for s in h["services"] if s["unauthenticated"]),
            "cves": len(uniq),
            "possible_cves": len(possible - set(uniq)),
            "kev": sum(1 for c in uniq.values() if c["kev"]),
            "ransomware": sum(1 for c in uniq.values() if c["kev"] and c["kev"]["ransomware"]),
            "exploits": sum(c["exploit_count"] for c in uniq.values()),
            "cves_with_exploit": sum(1 for c in uniq.values() if c["exploit_count"]),
            "pocs": sum(c["poc_count"] or 0 for c in uniq.values()),
            "max_cvss": max(cvss) if cvss else None,
            "max_epss": max(epss) if epss else None,
        }
        h["threats"] = map_threats(cfg.rules, [
            {"protocol": s["protocol"], "port": s["port"], "unauthenticated": s["unauthenticated"],
             "cves": [{"cve": c["cve"], "vector": c["vector"], "cwes": [w["id"] for w in c["cwes"]],
                       "kev": bool(c["kev"]), "exploit_count": c["exploit_count"]}
                      for c in s["cves"] if c["match"] != "product_only"]}
            for s in h["services"]
        ])
        patterns: dict[str, dict] = {}
        for c in uniq.values():
            for p in c["attack_patterns"]:
                entry = patterns.setdefault(p["id"], {**p, "cves": []})
                entry["cves"].append(c["cve"])
        h["attack_patterns"] = sorted(
            patterns.values(),
            key=lambda p: ({"High": 0, "Medium": 1, "Low": 2}.get(p.get("likelihood"), 3), p["id"]),
        )
        out.append(h)
    out.sort(key=lambda h: (PRIORITY_ORDER.get(h["priority"], 9), -(h["summary"]["max_cvss"] or 0), h["ip"]))
    return out


# --------------------------------------------------------------------------- rendering

def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def link(url: str | None, text: str | None = None) -> str:
    if not url or not str(url).lower().startswith(("http://", "https://")):
        return e(text or url or "")
    return f'<a href="{e(url)}" rel="noopener noreferrer" target="_blank">{e(text or url)}</a>'


def fname(ip: str) -> str:
    return ip.replace(":", "_")


CSS = """
:root{--bg:#fafaf9;--fg:#1c1917;--muted:#6b6b66;--card:#fff;--line:#e5e4e0;--p1:#c62828;--p2:#e07b00;--p3:#8d8a80;
--kev:#7f1d1d;--link:#1d4ed8;--chip:#f1f0ec}
@media(prefers-color-scheme:dark){:root{--bg:#141413;--fg:#ecebe6;--muted:#a3a29b;--card:#1d1d1b;--line:#33332f;
--chip:#2a2a27;--link:#8ab4ff;--kev:#fca5a5}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",
Roboto,sans-serif}a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}
main{max-width:1180px;margin:0 auto;padding:28px 20px 60px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px}
h3{font-size:15px;margin:0}.muted{color:var(--muted)}.mono{font-family:ui-monospace,Consolas,monospace}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:22px}.card span{color:var(--muted);font-size:12px}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}
.P1{background:var(--p1)}.P2{background:var(--p2)}.P3{background:var(--p3)}
.chip{display:inline-block;background:var(--chip);border-radius:6px;padding:1px 7px;margin:2px 4px 2px 0;font-size:12px}
.kev{color:var(--kev);font-weight:700}.match-version,.match-all_versions{outline:1px solid var(--p2)}
.match-product_only{opacity:.75;font-style:italic}
.decoy{background:#5b4a1d;color:#fde68a}.banner{border:1px solid var(--p2);background:var(--chip);border-radius:10px;padding:10px 14px;margin:12px 0}table{width:100%;border-collapse:collapse;background:var(--card);
border:1px solid var(--line);border-radius:10px;overflow:hidden}th,td{text-align:left;padding:7px 10px;
border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--muted);font-weight:600;
background:var(--chip)}tr:last-child td{border-bottom:0}.svc{background:var(--card);border:1px solid var(--line);
border-radius:12px;padding:16px 18px;margin:14px 0}.svc-head{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.note{border-left:3px solid var(--p2);padding:6px 10px;margin:10px 0;background:var(--chip);border-radius:0 6px 6px 0}
details.cve{border-top:1px solid var(--line);padding:10px 0}details.cve>summary{cursor:pointer;list-style:none}
details.cve>summary::-webkit-details-marker{display:none}.cve-body{padding:8px 0 0 14px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:800px){.grid2{grid-template-columns:1fr}}
.kv td:first-child{color:var(--muted);width:42%}.small{font-size:12px}.filters{display:flex;gap:8px;margin:12px 0}
input,select{font:inherit;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg)}
footer{margin-top:40px;color:var(--muted);font-size:12px}
"""
CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
       "base-uri 'none'; form-action 'none'")


def _page(title: str, body: str, script: str = "") -> str:
    return (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
        f'<meta name="referrer" content="no-referrer"><title>{e(title)}</title><style>{CSS}</style></head>'
        f"<body><main>{body}</main>{f'<script>{script}</script>' if script else ''}</body></html>"
    )


def _footer(meta: dict) -> str:
    return (
        f"<footer>Generated {e(meta['generated'])} by scadawatch {e(meta['version'])} from run #{e(meta['run_id'])} "
        f"(scope <span class=mono>{e(meta['scope'])}</span>). Passive data only: Shodan, CISA KEV, FIRST EPSS, NIST NVD, "
        "MITRE CWE/CAPEC/ATT&amp;CK for ICS, Exploit-DB, Metasploit, nomi-sec PoC-in-GitHub, RDAP. No host was "
        "contacted. Vulnerabilities are inferred from reported versions; threat vectors are a heuristic mapping. "
        "Confidential: contains details of unpatched systems.</footer>"
    )


def _exploit_tables(ex: dict) -> str:
    parts = []
    if ex["metasploit"]:
        rows = "".join(
            f"<tr><td>{link(m['url'], m['ref'])}</td><td>{e(m['title'])}</td><td>{e(m['kind'])}</td>"
            f"<td>{e(m.get('rank'))}</td><td>{e(m['published'])}</td></tr>" for m in ex["metasploit"])
        parts.append(f"<h4>Metasploit modules ({len(ex['metasploit'])})</h4><table><tr><th>Module</th><th>Name</th>"
                     f"<th>Type</th><th>Rank</th><th>Disclosed</th></tr>{rows}</table>")
    if ex["exploitdb"]:
        rows = "".join(
            f"<tr><td>{link(x['url'], 'EDB-' + str(x['ref']))}</td><td>{e(x['title'])}</td><td>{e(x['kind'])}</td>"
            f"<td>{e(x['platform'])}</td><td>{e(x['published'])}</td><td>{'yes' if x.get('verified') else 'no'}</td></tr>"
            for x in ex["exploitdb"])
        parts.append(f"<h4>Exploit-DB ({len(ex['exploitdb'])})</h4><table><tr><th>ID</th><th>Title</th><th>Type</th>"
                     f"<th>Platform</th><th>Published</th><th>Verified</th></tr>{rows}</table>")
    if ex["github"]:
        total = ex.get("github_total") or len(ex["github"])
        rows = "".join(
            f"<tr><td>{link(g['url'], g['ref'])}</td><td>{e(g['stars'])}</td><td>{e(g['published'])}</td>"
            f"<td class=small>{e(g['title'])}</td></tr>" for g in ex["github"])
        parts.append(f"<h4>GitHub PoC repositories ({total}{', top ' + str(len(ex['github'])) + ' by stars' if total > len(ex['github']) else ''})"
                     f" <span class='muted small'>unverified; may be fake or malicious, do not run</span></h4>"
                     f"<table><tr><th>Repository</th><th>Stars</th><th>Created</th><th>Description</th></tr>{rows}</table>")
    if not parts:
        return "<p class=muted>No public exploit, Metasploit module or PoC repository is known.</p>"
    return "".join(parts)


MATCH_LABEL = {
    "shodan": ("Shodan match", "Listed by Shodan for this service."),
    "version": ("firmware in vulnerable range", "Inferred from the banner: the reported firmware is inside NVD's vulnerable version range."),
    "all_versions": ("all versions affected", "Inferred from the banner: NVD marks every version of this product vulnerable."),
    "product_only": ("possible: version unknown", "Inferred from the banner: the product matches, but the firmware could not be compared. Not counted in the priority."),
}


def _cve_html(c: dict) -> str:
    sev = f"CVSS {c['cvss']:.1f}" if c["cvss"] is not None else "CVSS n/a"
    label, tip = MATCH_LABEL.get(c.get("match") or "shodan", MATCH_LABEL["shodan"])
    badges = [f"<span class='chip match-{e(c.get('match'))}' title='{e(tip)}'>{e(label)}</span>",
              f"<span class=chip>{e(sev)}{' v' + e(c['cvss_version']) if c['cvss_version'] else ''}</span>"]
    if c["kev"]:
        badges.insert(0, "<span class='chip kev'>CISA KEV</span>")
        if c["kev"]["ransomware"]:
            badges.insert(1, "<span class='chip kev'>ransomware use</span>")
    if c["epss"] is not None:
        badges.append(f"<span class=chip>EPSS {c['epss']:.3f} ({(c['epss_percentile'] or 0) * 100:.0f}th pct)</span>")
    if c["exploit_count"]:
        badges.append(f"<span class=chip>{c['exploit_count']} exploit(s)</span>")
    if c["poc_count"]:
        badges.append(f"<span class=chip>{c['poc_count']} PoC repo(s)</span>")
    cwes = ", ".join(f"{e(w['id'])} {e(w['name'])}" for w in c["cwes"]) or "n/a"
    vec = "".join(f"<tr><td>{e(v['metric'])}</td><td>{e(v['value'])}</td></tr>" for v in c["vector_detail"])
    kev = (f"<tr><td>CISA KEV</td><td class=kev>Added {e(c['kev']['date_added'])}: {e(c['kev']['name'])}"
           f"{' (known ransomware use)' if c['kev']['ransomware'] else ''}</td></tr>") if c["kev"] else ""
    refs = "".join(f"<li>{link(u)}</li>" for u in c["references"])
    matched = (f"<tr><td>Matched product</td><td class='mono small'>{e(c['matched_cpe'])}</td></tr>"
               if c.get("matched_cpe") else "")
    pats = "".join(
        f"<span class=chip title='{e(p.get('likelihood'))} likelihood, {e(p.get('severity'))} severity'>"
        f"{link('https://capec.mitre.org/data/definitions/' + p['id'].split('-')[1] + '.html', p['id'])} "
        f"{e(p.get('name'))}</span>" for p in c["attack_patterns"])
    return (
        f"<details class=cve{' open' if (c['kev'] or c['exploit_count']) and c.get('match') != 'product_only' else ''}><summary><h3>"
        f"{link(c['url'], c['cve'])} <span class=muted>{e(c['vector_summary'])}</span></h3>{''.join(badges)}</summary>"
        f"<div class=cve-body><p>{e(c['description']) or '<span class=muted>No NVD description cached.</span>'}</p>"
        f"<div class=grid2><table class=kv><tr><td>Weakness</td><td>{cwes}</td></tr>{kev}"
        f"{matched}"
        f"<tr><td>Published</td><td>{e(c['published'])}</td></tr>"
        f"<tr><td>Vector</td><td class='mono small'>{e(c['vector'])}</td></tr></table>"
        f"<table class=kv>{vec or '<tr><td>Vector</td><td>n/a</td></tr>'}</table></div>"
        f"{'<p><b>Attack patterns (CAPEC):</b> ' + pats + '</p>' if pats else ''}"
        f"{_exploit_tables(c['exploits'])}"
        f"{'<h4>References</h4><ul class=small>' + refs + '</ul>' if refs else ''}</div></details>"
    )


def _device_html(d: dict) -> str:
    if not any((d.get("vendor"), d.get("model"), d.get("order_number"), d.get("firmware"))):
        return ""
    parts = [("Device", " ".join(x for x in (d.get("vendor"), d.get("model")) if x)),
             ("Order number", d.get("order_number")), ("Firmware", d.get("firmware")),
             ("Identified as", d.get("identity") or "no identity rule; CVEs not inferred")]
    chips = "".join(f"<span class=chip>{e(k)}: <b>{e(v)}</b></span>" for k, v in parts if v)
    sim = "<span class='chip kev'>software server or simulator</span>" if d.get("simulator") else ""
    return f"<p class=small>{chips}{sim}</p>"


def host_html(h: dict, meta: dict) -> str:
    s = h["summary"]
    owner = h["owner"] or {}
    cards = "".join(
        f"<div class=card><b>{e(v)}</b><span>{e(k)}</span></div>" for k, v in (
            ("exposed services", s["services"]), ("without authentication", s["unauthenticated_services"]),
            ("CVEs", s["cves"]), ("possible CVEs", s.get("possible_cves", 0)), ("CISA KEV", s["kev"]), ("known exploits", s["exploits"]),
            ("PoC repos", s["pocs"]), ("max CVSS", f"{s['max_cvss']:.1f}" if s["max_cvss"] is not None else "n/a"),
            ("max EPSS", f"{s['max_epss']:.3f}" if s["max_epss"] is not None else "n/a"),
        ))
    ident = "".join(f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in (
        ("Organisation (Shodan)", e(h["org"])), ("ISP", e(h["isp"])), ("ASN", e(h["asn"])),
        ("Location", e(", ".join(x for x in (h["city"], h["country"]) if x))),
        ("Hostnames", e(", ".join(h["hostnames"])) or "<span class=muted>none</span>"),
        ("First / last seen", e(f"{h['first_seen'][:10]} / {h['last_seen'][:10]}")),
    ))
    own = "".join(f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in (
        ("Network", e(owner.get("network"))), ("Handle", e(owner.get("handle"))), ("Range", e(owner.get("cidr"))),
        ("Country", e(owner.get("country"))), ("Abuse contact", e(owner.get("abuse_contact"))),
        ("Registry", link(owner.get("registry"))),
    )) if owner else "<tr><td colspan=2 class=muted>No RDAP information (run 'scadawatch contacts').</td></tr>"
    threats = "".join(
        f"<tr><td>{link(t['url'], t['id'])}</td><td>{e(t['name'])}</td><td>{e(t['tactic'])}</td>"
        f"<td class=small>{'<br>'.join(e(x) for x in t['evidence'][:6])}</td></tr>" for t in h["threats"])
    pats = "".join(
        f"<tr><td>{link('https://capec.mitre.org/data/definitions/' + p['id'].split('-')[1] + '.html', p['id'])}</td>"
        f"<td>{e(p['name'])}</td><td>{e(p.get('likelihood'))}</td><td>{e(p.get('severity'))}</td>"
        f"<td class=small>{e(p['via'])} via {e(', '.join(p['cves']))}</td></tr>" for p in h["attack_patterns"])
    svcs = ""
    for sv in h["services"]:
        what = " ".join(x for x in (sv["product"], sv["version"]) if x) or "unknown product"
        svcs += (
            f"<div class=svc><div class=svc-head><span class='pill {e(sv['priority'])}'>{e(sv['priority'])}</span>"
            f"<h3 class=mono>{e(sv['port'])}/{e(sv['transport'])}</h3><b>{e(sv['protocol'])}</b><span>{e(what)}</span>"
            f"<span class='muted small'>{e(sv['confidence'])} confidence · {e(sv['status'])} · seen {e((sv['shodan_seen'] or '')[:10])}</span></div>"
            f"{_device_html(sv['device'])}"
            f"{'<div class=note>' + e(sv['protocol_notes']) + '</div>' if sv['protocol_notes'] else ''}"
            f"<p class=small><b>Priority reasons:</b> {e(sv['reasons'])}</p>"
            f"{''.join(_cve_html(c) for c in sv['cves']) or '<p class=muted>No CVE matched for the reported version.</p>'}</div>"
        )
    if h.get("decoy"):
        notice = (f"<div class=banner><b>Likely honeypot, lab or research sensor.</b> {e(h['decoy'])}. "
                  "Scored P3; the findings below describe what the emulated device claims to be.</div>")
    elif h.get("hosting"):
        notice = (f"<div class=banner>Data-centre address ({e(h['hosting'])}). Real plants rarely run here: this "
                  "may be a honeypot, lab or remote-access gateway.</div>")
    else:
        notice = ""
    body = (
        f"<p class=small><a href='../index.html'>&larr; all hosts</a></p>"
        f"<h1><span class='pill {e(h['priority'])}'>{e(h['priority'])}</span> <span class=mono>{e(h['ip'])}</span></h1>"
        f"<p class=muted>{e(h['org'])} · {e(h['asn'])} · {e(', '.join(s['protocols']))}</p>"
        f"{notice}"
        f"<div class=cards>{cards}</div>"
        f"<div class=grid2><div><h2>Host</h2><table class=kv>{ident}</table></div>"
        f"<div><h2>Network owner (RDAP)</h2><table class=kv>{own}</table></div></div>"
        f"<h2>Threat vectors: MITRE ATT&amp;CK for ICS ({len(h['threats'])})</h2>"
        f"<table><tr><th>Technique</th><th>Name</th><th>Tactic</th><th>Evidence</th></tr>{threats}</table>"
        f"<h2>Exposed services and vulnerabilities</h2>{svcs}"
        + (f"<h2>Attack patterns: MITRE CAPEC ({len(h['attack_patterns'])})</h2>"
           f"<p class='muted small'>From MITRE's CWE-to-CAPEC mapping for the weaknesses above.</p>"
           f"<table><tr><th>Pattern</th><th>Name</th><th>Likelihood</th><th>Severity</th><th>Through</th></tr>{pats}</table>"
           if pats else "")
        + _footer(meta)
    )
    return _page(f"{h['ip']} · scadawatch", body)


INDEX_JS = """
const q=document.getElementById('q'),p=document.getElementById('p'),d=document.getElementById('d'),
rows=[...document.querySelectorAll('tbody tr')];
function f(){const t=q.value.toLowerCase(),pr=p.value,dv=d.value;let n=0;rows.forEach(r=>{const k=r.dataset.d;
const ok=(!pr||r.dataset.p===pr)&&(dv==='nodecoy'?k!=='decoy':(!dv||k===dv))&&r.textContent.toLowerCase().includes(t);
r.style.display=ok?'':'none';n+=ok});
document.getElementById('n').textContent=n}
q.addEventListener('input',f);p.addEventListener('change',f);d.addEventListener('change',f);f();
"""


def index_html(hosts: list[dict], meta: dict) -> str:
    tot = {
        "hosts": len(hosts),
        "P1": sum(1 for h in hosts if h["priority"] == "P1"),
        "P2": sum(1 for h in hosts if h["priority"] == "P2"),
        "services": sum(h["summary"]["services"] for h in hosts),
        "CVEs": len({c["cve"] for h in hosts for s in h["services"] for c in s["cves"]}),
        "KEV CVEs": len({c["cve"] for h in hosts for s in h["services"] for c in s["cves"] if c["kev"]}),
        "hosts with exploits": sum(1 for h in hosts if h["summary"]["exploits"]),
        "likely decoys": sum(1 for h in hosts if h.get("decoy")),
    }
    cards = "".join(f"<div class=card><b>{e(v)}</b><span>{e(k)}</span></div>" for k, v in tot.items())
    rows = ""
    for h in hosts:
        s = h["summary"]
        max_cvss = f"{s['max_cvss']:.1f}" if s["max_cvss"] is not None else ""
        kind = "decoy" if h.get("decoy") else ("hosted" if h.get("hosting") else "site")
        tags = ""
        if h.get("decoy"):
            tags += f" <span class='chip decoy' title='{e(h['decoy'])}'>likely decoy</span>"
        elif h.get("hosting"):
            tags += f" <span class=chip title='Data-centre address'>{e(h['hosting'])}</span>"
        rows += (
            f"<tr data-p='{e(h['priority'])}' data-d='{kind}'><td><span class='pill {e(h['priority'])}'>{e(h['priority'])}</span></td>"
            f"<td class=mono><a href='hosts/{e(fname(h['ip']))}.html'>{e(h['ip'])}</a>{tags}</td><td>{e(h['org'])}</td>"
            f"<td>{e(h['asn'])}</td><td>{e(', '.join(s['protocols']))}</td><td>{e(s['cves'])}</td>"
            f"<td class=kev>{e(s['kev'] or '')}</td><td>{e(s['exploits'] or '')}</td><td>{e(s['pocs'] or '')}</td>"
            f"<td>{e(max_cvss)}</td>"
            f"<td>{e(len(h['threats']))}</td></tr>"
        )
    body = (
        f"<h1>ICS exposure map</h1><p class=muted>Run #{e(meta['run_id'])} · scope <span class=mono>{e(meta['scope'])}</span>"
        f" · {e(meta['generated'])}</p><div class=cards>{cards}</div>"
        f"<div class=filters><input id=q placeholder='Filter by IP, organisation, protocol, ASN...' size=40>"
        f"<select id=p><option value=''>All priorities</option><option>P1</option><option>P2</option><option>P3</option>"
        f"</select><select id=d><option value='nodecoy'>Excluding likely decoys</option><option value=''>All hosts</option>"
        f"<option value='site'>Not in data centres</option><option value='hosted'>Data-centre, not decoy</option>"
        f"<option value='decoy'>Likely decoys</option></select>"
        f"<span class=muted style='align-self:center'><span id=n>{len(hosts)}</span> hosts</span></div>"
        f"<table><thead><tr><th>Priority</th><th>Host</th><th>Organisation</th><th>ASN</th><th>Protocols</th><th>CVEs</th>"
        f"<th>KEV</th><th>Exploits</th><th>PoCs</th><th>Max CVSS</th><th>Techniques</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>{_footer(meta)}"
    )
    return _page("scadawatch exposure map", body, INDEX_JS)


def write(cfg: Config, con: sqlite3.Connection, run_id: int, only_ip: str | None = None) -> Path:
    from . import __version__

    run = con.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    hosts = build(cfg, con, run_id, only_ip=only_ip)
    meta = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "version": __version__, "run_id": run_id, "scope": run["scope"] if run else "",
    }
    out = cfg.out_dir / "map" / f"run{run_id:05d}"
    (out / "hosts").mkdir(parents=True, exist_ok=True)
    for h in hosts:
        (out / "hosts" / f"{fname(h['ip'])}.json").write_text(
            json.dumps(h, indent=2, ensure_ascii=False), encoding="utf-8")
        (out / "hosts" / f"{fname(h['ip'])}.html").write_text(host_html(h, meta), encoding="utf-8")
    if not only_ip:
        (out / "map.json").write_text(json.dumps({"meta": meta, "hosts": hosts}, indent=2, ensure_ascii=False),
                                      encoding="utf-8")
        (out / "index.html").write_text(index_html(hosts, meta), encoding="utf-8")
    audit.append(cfg.audit_path, "map", run_id=run_id, hosts=len(hosts), output=str(out), only_ip=only_ip)
    log.info("Vulnerability map: %d hosts -> %s", len(hosts), out / ("index.html" if not only_ip else "hosts"))
    return out
