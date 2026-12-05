"""Public intelligence feeds, downloaded at most once per max_age_hours and parsed offline.

KEV (CISA), EPSS (FIRST), Exploit-DB and Metasploit indexes. Only metadata is read:
exploit code is never downloaded.
"""
from __future__ import annotations

import csv
import gzip
import json
import logging
import re
import sqlite3
import time
from collections import Counter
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
}

DEFAULT_URLS = {
    "cwe_url": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
}


def _fresh(path: Path, max_age_h: float) -> bool:
    return path.exists() and (time.time() - path.stat().st_mtime) < max_age_h * 3600


def refresh(cfg: Config, force: bool = False) -> dict[str, Path]:
    """Download any feed that is missing or older than max_age_hours."""
    import httpx

    d = cfg.feeds_dir
    d.mkdir(parents=True, exist_ok=True)
    max_age = float(cfg.feeds.get("max_age_hours", 24))
    paths = {}
    with httpx.Client(follow_redirects=True, timeout=120, headers={"User-Agent": "scadawatch/0.2"}) as http:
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
    kev: dict[str, tuple[str, bool]] = field(default_factory=dict)    # cve -> (date_added, ransomware)
    epss: dict[str, tuple[float, float]] = field(default_factory=dict)  # cve -> (score, percentile)
    exploitdb: Counter = field(default_factory=Counter)
    metasploit: Counter = field(default_factory=Counter)


def load_kev(path: Path) -> dict[str, tuple[str, bool]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for v in data.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").upper()
        if cve:
            out[cve] = (v.get("dateAdded", ""), (v.get("knownRansomwareCampaignUse") or "").lower() == "known")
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


def load_exploitdb(path: Path) -> Counter:
    counts: Counter = Counter()
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            for cve in set(CVE_RE.findall(row.get("codes") or "")):
                counts[cve.upper()] += 1
    return counts


def load_metasploit(path: Path) -> Counter:
    data = json.loads(path.read_text(encoding="utf-8"))
    counts: Counter = Counter()
    for mod in data.values():
        refs = mod.get("references") or []
        for cve in {r.upper() for r in refs if isinstance(r, str) and CVE_RE.fullmatch(r)}:
            counts[cve] += 1
    return counts


def load(cfg: Config, wanted: set[str] | None = None) -> Intel:
    d = cfg.feeds_dir
    intel = Intel()
    loaders = [
        ("kev", "kev.json", lambda p: setattr(intel, "kev", load_kev(p))),
        ("epss", "epss.csv.gz", lambda p: setattr(intel, "epss", load_epss(p, wanted))),
        ("exploitdb", "exploitdb.csv", lambda p: setattr(intel, "exploitdb", load_exploitdb(p))),
        ("metasploit", "metasploit.json", lambda p: setattr(intel, "metasploit", load_metasploit(p))),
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
    """Write intelligence for every distinct CVE seen on any service. Returns the count."""
    cves = [r["cve"] for r in con.execute("SELECT DISTINCT cve FROM service_cves")]
    ts = now()
    rows = []
    for cve in cves:
        kev = intel.kev.get(cve)
        ep = intel.epss.get(cve)
        rows.append((
            cve,
            int(kev is not None),
            kev[0] if kev else None,
            int(bool(kev and kev[1])),
            ep[0] if ep else None,
            ep[1] if ep else None,
            intel.exploitdb.get(cve, 0),
            intel.metasploit.get(cve, 0),
            ts,
        ))
    con.executemany(
        "INSERT INTO cve_intel (cve, kev, kev_date_added, kev_ransomware, epss, epss_percentile, "
        "exploitdb, metasploit, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(cve) DO UPDATE SET kev=excluded.kev, kev_date_added=excluded.kev_date_added, "
        "kev_ransomware=excluded.kev_ransomware, epss=excluded.epss, "
        "epss_percentile=excluded.epss_percentile, exploitdb=excluded.exploitdb, "
        "metasploit=excluded.metasploit, updated=excluded.updated",
        rows,
    )
    con.commit()
    return len(rows)
