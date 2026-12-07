"""NVD 2.0 enrichment: CVSS v3/v4 score, CWE ids, vendor advisories.

The API key is optional. Without one NVD allows 5 requests per 30 s, with one 50; the client
spaces requests accordingly, caches every answer in SQLite and re-fetches only after
nvd.max_age_days. Only CVEs on services in the current run are looked up.
"""
from __future__ import annotations

import logging
import os
import sqlite3
import time

from .config import Config
from .db import days_ago, now

log = logging.getLogger(__name__)

METRIC_KEYS = [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")]
SKIP_CWES = {"NVD-CWE-Other", "NVD-CWE-noinfo"}


def parse(cve: dict) -> dict:
    """Extract the fields scadawatch uses from one NVD 2.0 'cve' object."""
    metrics = cve.get("metrics") or {}
    best = None
    for key, version in METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = [e for e in entries if e.get("type") == "Primary"]
        entry = (primary or entries)[0]
        data = entry.get("cvssData") or {}
        best = {
            "cvss": data.get("baseScore"),
            "cvss_version": version,
            "severity": data.get("baseSeverity") or entry.get("baseSeverity"),
            "vector": data.get("vectorString"),
        }
        # Prefer v3.x over v4.0 when both exist: v3.1 is what most advisories quote.
        if version == "4.0" and (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30")):
            continue
        break
    cwes = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in SKIP_CWES and v not in cwes:
                cwes.append(v)
    desc = next((d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    advisories = []
    for r in cve.get("references") or []:
        if "Vendor Advisory" in (r.get("tags") or []) and r.get("url") not in advisories:
            advisories.append(r["url"])
    return {
        **(best or {"cvss": None, "cvss_version": None, "severity": None, "vector": None}),
        "cwes": " ".join(cwes),
        "description": desc,
        "advisories": "\n".join(advisories[:5]),
        "published": cve.get("published"),
    }


class NvdClient:
    def __init__(self, url: str, api_key: str | None, http=None):
        import httpx

        self.url = url
        self.api_key = api_key
        self.interval = 0.7 if api_key else 6.5   # stay under 50/30 s or 5/30 s
        self._last = 0.0
        headers = {"User-Agent": "scadawatch/0.4.1"}
        if api_key:
            headers["apiKey"] = api_key
        self.http = http or httpx.Client(timeout=60, headers=headers, follow_redirects=True)

    def _wait(self) -> None:
        delta = time.monotonic() - self._last
        if delta < self.interval:
            time.sleep(self.interval - delta)
        self._last = time.monotonic()

    def get(self, cve_id: str) -> dict | None:
        """Return the NVD 'cve' object, None if NVD has no such CVE. Raises after retries."""
        for attempt in range(4):
            self._wait()
            r = self.http.get(self.url, params={"cveId": cve_id})
            if r.status_code == 200:
                vulns = r.json().get("vulnerabilities") or []
                return vulns[0]["cve"] if vulns else None
            if r.status_code == 404:
                return None
            if r.status_code in (403, 429, 500, 502, 503, 504):
                backoff = 10 * (attempt + 1)
                log.warning("NVD %s for %s; retrying in %ds", r.status_code, cve_id, backoff)
                time.sleep(backoff)
                continue
            r.raise_for_status()
        raise RuntimeError(f"NVD lookup failed for {cve_id} after retries")


def enrich(cfg: Config, con: sqlite3.Connection, run_id: int, client: NvdClient | None = None) -> int:
    """Look up CVEs of this run that are missing or stale in cve_nvd. Returns lookups made."""
    conf = cfg.section("nvd")
    if not conf.get("enabled", True):
        log.info("NVD enrichment disabled")
        return 0
    stale = days_ago(float(conf["max_age_days"]))
    todo = [
        r["cve"]
        for r in con.execute(
            "SELECT DISTINCT sc.cve FROM service_cves sc JOIN services s ON s.id = sc.service_id "
            "LEFT JOIN cve_nvd n ON n.cve = sc.cve "
            "WHERE s.last_run_id = ? AND (n.cve IS NULL OR n.fetched < ?) ORDER BY sc.cve",
            (run_id, stale),
        )
    ]
    limit = int(conf["max_lookups_per_run"])
    if not todo:
        log.info("NVD: all CVEs cached")
        return 0
    if len(todo) > limit:
        log.warning("NVD: %d CVEs need lookup, doing %d this run (max_lookups_per_run)", len(todo), limit)
        todo = todo[:limit]
    key = os.environ.get(conf["api_key_env"], "").strip() or None
    if client is None:
        client = NvdClient(conf["url"], key)
    eta = len(todo) * client.interval
    log.info("NVD: looking up %d CVEs (%s key, about %.0f s)", len(todo), "with" if key else "no", eta)
    done = 0
    for cve_id in todo:
        try:
            cve = client.get(cve_id)
        except Exception as exc:
            log.error("NVD: %s failed (%s); stopping NVD for this run", cve_id, exc)
            break
        rec = parse(cve) if cve else {}
        con.execute(
            "INSERT INTO cve_nvd (cve, cvss, cvss_version, severity, vector, cwes, description, advisories, "
            "published, status, fetched) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(cve) DO UPDATE SET cvss=excluded.cvss, cvss_version=excluded.cvss_version, "
            "severity=excluded.severity, vector=excluded.vector, cwes=excluded.cwes, "
            "description=excluded.description, advisories=excluded.advisories, "
            "published=excluded.published, status=excluded.status, fetched=excluded.fetched",
            (
                cve_id, rec.get("cvss"), rec.get("cvss_version"), rec.get("severity"), rec.get("vector"),
                rec.get("cwes"), rec.get("description"), rec.get("advisories"), rec.get("published"),
                "found" if cve else "not_found", now(),
            ),
        )
        done += 1
        if done % 25 == 0:
            con.commit()
            log.info("NVD: %d/%d", done, len(todo))
    con.commit()
    return done
