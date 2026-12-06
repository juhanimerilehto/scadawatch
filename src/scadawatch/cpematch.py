"""Firmware-to-CVE matching for ICS devices identified from their banners.

For every product CPE named by an identities rule (e.g. cpe:2.3:o:siemens:simatic_s7-1200_cpu_firmware),
all CVEs NVD lists for that product are fetched once and cached, together with the vulnerable
version ranges that NVD's configurations give for that product. Each device's firmware version is
then compared locally:

  version        firmware falls inside a vulnerable range, or equals a listed vulnerable version
  all_versions   NVD marks every version of the product vulnerable
  product_only   the product matches but the banner gave no comparable version (shown, not scored)

The full CVE records also fill the NVD cache (cve_nvd), so no second lookup is needed.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3

from .config import Config
from .db import days_ago, now
from .identity import Identity, match_rules
from .nvd import NvdClient, parse

log = logging.getLogger(__name__)

SCORED_MATCHES = ("shodan", "version", "all_versions")


def vkey(v: str) -> tuple:
    """Comparable key for firmware versions: '4.2.2' < '4.10' ; '2.60' -> (2, 60)."""
    parts = re.findall(r"\d+|[a-zA-Z]+", v or "")
    return tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts)


def _version_field(criteria: str) -> str:
    parts = criteria.split(":")
    return parts[5] if len(parts) > 5 else "*"


def _product_of(criteria: str) -> str:
    return ":".join(criteria.split(":")[:5])


def extract(cve: dict, product: str) -> list[dict]:
    """Vulnerable version criteria in a CVE's configurations for one product CPE."""
    out = []
    prod = product.replace("\\/", "/").lower()
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                if _product_of(m.get("criteria", "")).replace("\\/", "/").lower() != prod:
                    continue
                out.append({
                    "version": _version_field(m["criteria"]),
                    "start_incl": m.get("versionStartIncluding"),
                    "start_excl": m.get("versionStartExcluding"),
                    "end_incl": m.get("versionEndIncluding"),
                    "end_excl": m.get("versionEndExcluding"),
                })
    return out


def evaluate(criteria: list[dict], firmware: str | None, compare: bool = True) -> str | None:
    """Return the strongest match for a device version against a CVE's criteria for one product."""
    best = None
    rank = {"version": 0, "all_versions": 1, "product_only": 2}
    for c in criteria:
        ranged = any(c.get(k) for k in ("start_incl", "start_excl", "end_incl", "end_excl"))
        exact = c["version"] not in ("*", "-", "")
        if not ranged and not exact:
            result = "all_versions"
        elif not firmware or not compare:
            result = "product_only"
        else:
            v = vkey(firmware)
            if exact and not ranged:
                ok = v == vkey(c["version"].replace("\\", ""))
            else:
                ok = True
                if c.get("start_incl") and v < vkey(c["start_incl"]):
                    ok = False
                if c.get("start_excl") and v <= vkey(c["start_excl"]):
                    ok = False
                if c.get("end_incl") and v > vkey(c["end_incl"]):
                    ok = False
                if c.get("end_excl") and v >= vkey(c["end_excl"]):
                    ok = False
            result = "version" if ok else None
        if result and (best is None or rank[result] < rank[best]):
            best = result
    return best


def fetch_product(client: NvdClient, product: str) -> list[dict]:
    """All CVE objects NVD associates with a product CPE (paged)."""
    out, start = [], 0
    while True:
        client._wait()
        r = client.http.get(client.url, params={"virtualMatchString": product, "resultsPerPage": 2000,
                                                "startIndex": start})
        if r.status_code == 404:
            return out
        r.raise_for_status()
        data = r.json()
        out += [v["cve"] for v in data.get("vulnerabilities") or []]
        start += data.get("resultsPerPage") or 0
        if not data.get("resultsPerPage") or start >= data.get("totalResults", 0):
            return out


def refresh_products(cfg: Config, con: sqlite3.Connection, products: set[str], client: NvdClient | None = None) -> int:
    conf = cfg.section("nvd")
    stale = days_ago(float(conf["max_age_days"]))
    cached = {r["product"] for r in con.execute("SELECT product FROM cpe_fetch WHERE fetched >= ?", (stale,))}
    todo = sorted(products - cached)
    if not todo:
        return 0
    if client is None:
        import os

        client = NvdClient(conf["url"], os.environ.get(conf["api_key_env"], "").strip() or None)
    log.info("NVD: fetching CVEs for %d device product(s)", len(todo))
    done = 0
    for product in todo:
        try:
            cves = fetch_product(client, product)
        except Exception as exc:
            log.error("NVD product lookup failed for %s (%s); stopping product lookups", product, exc)
            break
        con.execute("DELETE FROM cpe_cves WHERE product=?", (product,))
        for cve in cves:
            crit = extract(cve, product)
            if not crit:
                continue
            con.execute("INSERT OR REPLACE INTO cpe_cves (product, cve, criteria) VALUES (?, ?, ?)",
                        (product, cve["id"], json.dumps(crit)))
            rec = parse(cve)
            con.execute(
                "INSERT INTO cve_nvd (cve, cvss, cvss_version, severity, vector, cwes, description, advisories, "
                "published, status, fetched) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'found', ?) "
                "ON CONFLICT(cve) DO UPDATE SET cvss=excluded.cvss, cvss_version=excluded.cvss_version, "
                "severity=excluded.severity, vector=excluded.vector, cwes=excluded.cwes, "
                "description=excluded.description, advisories=excluded.advisories, published=excluded.published, "
                "status='found', fetched=excluded.fetched",
                (cve["id"], rec["cvss"], rec["cvss_version"], rec["severity"], rec["vector"], rec["cwes"],
                 rec["description"], rec["advisories"], rec["published"], now()),
            )
        con.execute(
            "INSERT INTO cpe_fetch (product, total, fetched) VALUES (?, ?, ?) "
            "ON CONFLICT(product) DO UPDATE SET total=excluded.total, fetched=excluded.fetched",
            (product, len(cves), now()),
        )
        con.commit()
        done += 1
    return done


def identity_of(row: sqlite3.Row, cfg: Config) -> Identity:
    ident = Identity(vendor=row["device_vendor"] or "", model=row["device_model"] or "",
                     order=row["device_order"] or "", firmware=row["firmware"] or "")
    return match_rules(ident, row["protocol"], cfg.rules.identities)


def match_run(cfg: Config, con: sqlite3.Connection, run_id: int, client: NvdClient | None = None) -> dict:
    """Attach banner-inferred CVEs to the run's identified devices. Returns counters."""
    rows = con.execute(
        "SELECT * FROM services WHERE last_run_id=? AND (device_vendor IS NOT NULL OR device_order IS NOT NULL)",
        (run_id,),
    ).fetchall()
    idents = {r["id"]: identity_of(r, cfg) for r in rows}
    products = {p for i in idents.values() for p in i.cpes}
    stats = {"identified": len(rows), "with_rule": sum(1 for i in idents.values() if i.cpes), "links": 0}
    if not products:
        return stats
    if cfg.section("nvd").get("enabled", True):
        refresh_products(cfg, con, products, client)
    for r in rows:
        ident = idents[r["id"]]
        con.execute("UPDATE services SET identity=? WHERE id=?", (ident.name or None, r["id"]))
        con.execute("DELETE FROM service_cves WHERE service_id=? AND source='banner'", (r["id"],))
        if not ident.cpes:
            continue
        shodan_cves = {x[0] for x in con.execute("SELECT cve FROM service_cves WHERE service_id=?", (r["id"],))}
        found: dict[str, tuple[str, str]] = {}
        rank = {"version": 0, "all_versions": 1, "product_only": 2}
        for product in ident.cpes:
            for row in con.execute("SELECT cve, criteria FROM cpe_cves WHERE product=?", (product,)):
                m = evaluate(json.loads(row["criteria"]), ident.firmware, ident.compare_versions)
                if m and (row["cve"] not in found or rank[m] < rank[found[row["cve"]][0]]):
                    found[row["cve"]] = (m, product)
        for cve, (m, product) in found.items():
            if cve in shodan_cves:
                continue
            con.execute(
                "INSERT OR REPLACE INTO service_cves (service_id, cve, cvss, source, match, cpe) "
                "VALUES (?, ?, NULL, 'banner', ?, ?)", (r["id"], cve, m, product))
            stats["links"] += 1
    con.commit()
    log.info("Device identities: %d services identified, %d matched a rule, %d CVE links inferred from banners",
             stats["identified"], stats["with_rule"], stats["links"])
    return stats
