"""Public intelligence feeds, downloaded at most once per max_age_hours and parsed offline.

KEV (CISA), EPSS (FIRST), Exploit-DB and Metasploit indexes, MITRE CWE and CAPEC catalogues.
Only metadata is read: exploit code is never downloaded.
"""
from __future__ import annotations

import csv
import gzip
import json
import logging
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path

from .config import Config
from .db import now

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

FILES = {
    "kev": ("kev_url", "kev.json"),
    "epss": ("epss_url", "epss.csv.gz"),
    "exploitdb": ("exploitdb_url", "exploitdb.csv"),
    "metasploit": ("metasploit_url", "metasploit.json"),
    "cwe": ("cwe_url", "cwe.xml.zip"),
    "capec": ("capec_url", "capec.xml"),
}

DEFAULT_URLS = {
    "cwe_url": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    "capec_url": "https://capec.mitre.org/data/xml/capec_latest.xml",
}

MSF_RANKS = {600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average", 100: "low", 0: "manual"}
MSF_SOURCE = "https://github.com/rapid7/metasploit-framework/blob/master"


def _fresh(path: Path, max_age_h: float) -> bool:
    return path.exists() and (time.time() - path.stat().st_mtime) < max_age_h * 3600


def refresh(cfg: Config, force: bool = False) -> dict[str, Path]:
    """Download any feed that is missing or older than max_age_hours."""
    import httpx

    d = cfg.feeds_dir
    d.mkdir(parents=True, exist_ok=True)
    max_age = float(cfg.feeds.get("max_age_hours", 24))
    paths = {}
    with httpx.Client(follow_redirects=True, timeout=120, headers={"User-Agent": "scadawatch/0.4.2"}) as http:
        for name, (url_key, fname) in FILES.items():
            path = d / fname
            paths[name] = path
            if not force and _fresh(path, max_age):
                log.info("feed %-10s fresh (%s)", name, path.name)
                continue
            url = cfg.feeds.get(url_key) or DEFAULT_URLS.get(url_key)
            if not url:
                log.warning("feed %-10s no URL configured; skipped", name)
                continue
            tmp = path.with_suffix(path.suffix + ".part")
            try:
                with http.stream("GET", url) as r:
                    r.raise_for_status()
                    with tmp.open("wb") as fh:
                        for chunk in r.iter_bytes():
                            fh.write(chunk)
                tmp.replace(path)
                log.info("feed %-10s downloaded (%.1f MB)", name, path.stat().st_size / 1e6)
            except Exception as exc:
                tmp.unlink(missing_ok=True)
                if path.exists():
                    log.warning("feed %-10s download failed (%s); using cached copy", name, exc)
                else:
                    log.error("feed %-10s download failed and no cached copy: %s", name, exc)
    return paths


@dataclass
class Intel:
    kev: dict[str, dict] = field(default_factory=dict)                  # cve -> KEV fields
    epss: dict[str, tuple[float, float]] = field(default_factory=dict)  # cve -> (score, percentile)
    exploitdb: dict[str, list[dict]] = field(default_factory=dict)      # cve -> EDB entries
    metasploit: dict[str, list[dict]] = field(default_factory=dict)     # cve -> MSF modules


def load_kev(path: Path) -> dict[str, dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for v in data.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").upper()
        if cve:
            out[cve] = {
                "date_added": v.get("dateAdded", ""),
                "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                "name": v.get("vulnerabilityName", ""),
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
            }
    return out


def load_epss(path: Path, wanted: set[str] | None = None) -> dict[str, tuple[float, float]]:
    opener = gzip.open if path.suffix == ".gz" else open
    out = {}
    with opener(path, "rt", encoding="utf-8") as fh:
        lines = (ln for ln in fh if not ln.startswith("#"))
        for row in csv.DictReader(lines):
            cve = (row.get("cve") or "").upper()
            if wanted is not None and cve not in wanted:
                continue
            try:
                out[cve] = (float(row["epss"]), float(row["percentile"]))
            except (KeyError, ValueError):
                continue
    return out


def load_exploitdb(path: Path, wanted: set[str] | None = None) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            for cve in {c.upper() for c in CVE_RE.findall(row.get("codes") or "")}:
                if wanted is not None and cve not in wanted:
                    continue
                out.setdefault(cve, []).append({
                    "ref": row.get("id", ""),
                    "title": row.get("description", ""),
                    "kind": row.get("type", ""),
                    "platform": row.get("platform", ""),
                    "published": row.get("date_published", ""),
                    "verified": 1 if (row.get("verified") or "").strip() == "1" else 0,
                    "url": f"https://www.exploit-db.com/exploits/{row.get('id', '')}",
                })
    return out


def load_metasploit(path: Path, wanted: set[str] | None = None) -> dict[str, list[dict]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, list[dict]] = {}
    for mod in data.values():
        refs = mod.get("references") or []
        for cve in {r.upper() for r in refs if isinstance(r, str) and CVE_RE.fullmatch(r)}:
            if wanted is not None and cve not in wanted:
                continue
            rank = mod.get("rank")
            out.setdefault(cve, []).append({
                "ref": mod.get("fullname", ""),
                "title": mod.get("name", ""),
                "kind": mod.get("type", ""),
                "platform": mod.get("platform", "") if isinstance(mod.get("platform"), str) else "",
                "published": mod.get("disclosure_date") or "",
                "rank": MSF_RANKS.get(rank, str(rank) if rank is not None else ""),
                "url": MSF_SOURCE + mod["path"] if mod.get("path") else "",
            })
    return out


def load(cfg: Config, wanted: set[str] | None = None) -> Intel:
    d = cfg.feeds_dir
    intel = Intel()
    loaders = [
        ("kev", "kev.json", lambda p: setattr(intel, "kev", load_kev(p))),
        ("epss", "epss.csv.gz", lambda p: setattr(intel, "epss", load_epss(p, wanted))),
        ("exploitdb", "exploitdb.csv", lambda p: setattr(intel, "exploitdb", load_exploitdb(p, wanted))),
        ("metasploit", "metasploit.json", lambda p: setattr(intel, "metasploit", load_metasploit(p, wanted))),
    ]
    for name, fname, fn in loaders:
        path = d / fname
        if not path.exists():
            log.warning("feed %-10s missing (%s); its signal is treated as unknown", name, path)
            continue
        try:
            fn(path)
        except Exception as exc:
            log.error("feed %-10s could not be parsed: %s", name, exc)
    return intel


def enrich(con: sqlite3.Connection, intel: Intel) -> int:
    """Write KEV/EPSS/exploit intelligence for every distinct CVE seen. Returns the count."""
    cves = [r["cve"] for r in con.execute("SELECT DISTINCT cve FROM service_cves")]
    ts = now()
    rows = []
    for cve in cves:
        kev = intel.kev.get(cve)
        ep = intel.epss.get(cve)
        rows.append((
            cve,
            int(kev is not None),
            kev["date_added"] if kev else None,
            int(bool(kev and kev["ransomware"])),
            ep[0] if ep else None,
            ep[1] if ep else None,
            len(intel.exploitdb.get(cve, [])),
            len(intel.metasploit.get(cve, [])),
            kev["name"] if kev else None,
            ts,
        ))
    con.executemany(
        "INSERT INTO cve_intel (cve, kev, kev_date_added, kev_ransomware, epss, epss_percentile, "
        "exploitdb, metasploit, kev_name, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(cve) DO UPDATE SET kev=excluded.kev, kev_date_added=excluded.kev_date_added, "
        "kev_ransomware=excluded.kev_ransomware, epss=excluded.epss, "
        "epss_percentile=excluded.epss_percentile, exploitdb=excluded.exploitdb, "
        "metasploit=excluded.metasploit, kev_name=excluded.kev_name, updated=excluded.updated",
        rows,
    )
    # Exploit details: replace the feed-derived rows (GitHub rows are managed by pocs.py).
    for source, table in (("exploitdb", intel.exploitdb), ("metasploit", intel.metasploit)):
        if not table and not cves:
            continue
        con.executemany("DELETE FROM exploits WHERE cve=? AND source=?", [(c, source) for c in cves])
        con.executemany(
            "INSERT OR REPLACE INTO exploits (cve, source, ref, title, kind, platform, published, verified, "
            "rank, stars, url) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
            [
                (c, source, e["ref"], e["title"], e["kind"], e.get("platform", ""), e.get("published", ""),
                 e.get("verified"), e.get("rank"), e.get("url", ""))
                for c in cves for e in table.get(c, [])
            ],
        )
    con.commit()
    return len(rows)
