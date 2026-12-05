"""Retention: delete what is no longer needed (data minimisation; IPs can be personal data).

Services not seen for retention.services_days (with their CVE links), raw banner files older than
retention.raw_days, map folders older than retention.maps_days, and RDAP owner records no service
uses. CVE intelligence (public data) and the audit log are kept.
"""
from __future__ import annotations

import logging
import shutil
import sqlite3
import time

from . import audit
from .config import Config
from .db import days_ago

log = logging.getLogger(__name__)


def purge(cfg: Config, con: sqlite3.Connection, dry_run: bool = False) -> dict:
    r = cfg.section("retention")
    svc_cut = days_ago(float(r["services_days"]))
    raw_cut = time.time() - float(r["raw_days"]) * 86400
    map_cut = time.time() - float(r["maps_days"]) * 86400

    old_raw = []
    if cfg.raw_dir.exists():
        old_raw = [p for p in cfg.raw_dir.glob("*.jsonl.gz") if p.stat().st_mtime < raw_cut]
    map_root = cfg.out_dir / "map"
    old_maps = []
    if map_root.exists():
        old_maps = [p for p in map_root.glob("run*") if p.is_dir() and p.stat().st_mtime < map_cut]
    stats = {
        "services": con.execute("SELECT COUNT(*) FROM services WHERE last_seen < ?", (svc_cut,)).fetchone()[0],
        "raw_files": len(old_raw),
        "maps": len(old_maps),
        "contacts": 0,
    }
    if dry_run:
        log.info("Purge (dry run) would remove: %s", stats)
        return stats

    con.execute("DELETE FROM services WHERE last_seen < ?", (svc_cut,))
    stats["contacts"] = con.execute(
        "DELETE FROM contacts WHERE id NOT IN (SELECT contact_id FROM services WHERE contact_id IS NOT NULL)"
    ).rowcount
    con.commit()
    con.execute("VACUUM")
    for p in old_raw:
        p.unlink(missing_ok=True)
    for p in old_maps:
        shutil.rmtree(p, ignore_errors=True)
    audit.append(cfg.audit_path, "purge", **stats)
    log.info("Purged: %s", stats)
    return stats
