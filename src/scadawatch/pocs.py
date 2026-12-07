"""GitHub proof-of-concept repositories per CVE, from the public nomi-sec/PoC-in-GitHub index.

The index is one JSON file per CVE listing GitHub repositories that claim a PoC: name, link,
description, stars and dates. scadawatch stores that metadata only (the top `keep_top` by stars,
plus the total) and never clones or downloads a repository. These repos are unverified, and some
"PoCs" on GitHub are fakes or malware, so the map labels them that way.
"""
from __future__ import annotations

import logging
import sqlite3
import time

from .config import Config
from .db import days_ago, now

log = logging.getLogger(__name__)


class PocClient:
    def __init__(self, url_template: str, delay: float = 0.2, http=None):
        import httpx

        self.url_template = url_template
        self.delay = delay
        self.http = http or httpx.Client(timeout=60, follow_redirects=True,
                                         headers={"User-Agent": "scadawatch/0.4.2"})

    def get(self, cve_id: str) -> list[dict]:
        """Return the index entries for a CVE ([] when there are none). Raises on network errors."""
        year = cve_id.split("-")[1]
        url = self.url_template.format(year=year, cve=cve_id)
        for attempt in range(3):
            time.sleep(self.delay)
            r = self.http.get(url)
            if r.status_code == 200:
                data = r.json()
                return data if isinstance(data, list) else []
            if r.status_code == 404:
                return []
            if r.status_code in (429, 500, 502, 503, 504):
                time.sleep(10 * (attempt + 1))
                continue
            r.raise_for_status()
        raise RuntimeError(f"PoC index lookup failed for {cve_id}")


def enrich(cfg: Config, con: sqlite3.Connection, run_id: int, client: PocClient | None = None) -> int:
    """Fetch PoC metadata for CVEs of this run that are missing or stale. Returns lookups made."""
    conf = cfg.section("pocs")
    if not conf.get("enabled", True):
        log.info("GitHub PoC lookups disabled")
        return 0
    stale = days_ago(float(conf["max_age_days"]))
    todo = [
        r["cve"]
        for r in con.execute(
            "SELECT DISTINCT sc.cve FROM service_cves sc JOIN services s ON s.id = sc.service_id "
            "LEFT JOIN poc_fetch p ON p.cve = sc.cve WHERE s.last_run_id = ? AND (p.cve IS NULL OR p.fetched < ?) "
            "ORDER BY sc.cve",
            (run_id, stale),
        )
    ]
    if not todo:
        return 0
    limit = int(conf["max_lookups_per_run"])
    if len(todo) > limit:
        log.warning("PoC index: %d CVEs need lookup, doing %d this run", len(todo), limit)
        todo = todo[:limit]
    client = client or PocClient(conf["url"], float(conf["delay_seconds"]))
    keep = int(conf["keep_top"])
    log.info("PoC index: looking up %d CVEs", len(todo))
    done = 0
    for cve in todo:
        try:
            entries = client.get(cve)
        except Exception as exc:
            log.error("PoC index: %s failed (%s); stopping PoC lookups for this run", cve, exc)
            break
        top = sorted(entries, key=lambda e: e.get("stargazers_count") or 0, reverse=True)[:keep]
        con.execute("DELETE FROM exploits WHERE cve=? AND source='github'", (cve,))
        con.executemany(
            "INSERT OR REPLACE INTO exploits (cve, source, ref, title, kind, platform, published, verified, rank, "
            "stars, url) VALUES (?, 'github', ?, ?, 'poc', '', ?, NULL, NULL, ?, ?)",
            [
                (cve, e.get("full_name") or e.get("name") or "", (e.get("description") or "")[:300],
                 (e.get("created_at") or "")[:10], e.get("stargazers_count") or 0, e.get("html_url") or "")
                for e in top if e.get("html_url")
            ],
        )
        con.execute(
            "INSERT INTO poc_fetch (cve, total, fetched) VALUES (?, ?, ?) "
            "ON CONFLICT(cve) DO UPDATE SET total=excluded.total, fetched=excluded.fetched",
            (cve, len(entries), now()),
        )
        done += 1
        if done % 50 == 0:
            con.commit()
    con.commit()
    return done
