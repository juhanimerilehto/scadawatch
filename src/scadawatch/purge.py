"""Retention: delete what is no longer needed (data minimisation; IPs can be personal data).

services not seen for retention.services_days (with their CVE links and notification items),
raw banner files older than retention.raw_days, notification drafts and records older than
retention.notifications_days, and RDAP contacts no service uses. The audit log is kept.
"""
from __future__ import annotations

import logging
import sqlite3
import time

from . import audit
from .config import Config
from .db import days_ago

log = logging.getLogger(__name__)


def purge(cfg: Config, con: sqlite3.Connection, dry_run: bool = False) -> dict:
    r = cfg.section("retention")
    svc_cut = days_ago(float(r["services_days"]))
    notif_cut = days_ago(float(r["notifications_days"]))
    raw_cut = time.time() - float(r["raw_days"]) * 86400

    stats = {
        "services": con.execute("SELECT COUNT(*) FROM services WHERE last_seen < ?", (svc_cut,)).fetchone()[0],
        "notifications": con.execute(
            "SELECT COUNT(*) FROM notifications WHERE created < ?", (notif_cut,)
        ).fetchone()[0],
        "raw_files": 0,
        "contacts": 0,
    }
    old_raw = [p for p in cfg.raw_dir.glob("*.jsonl.gz") if p.stat().st_mtime < raw_cut] if cfg.raw_dir.exists() else []
    stats["raw_files"] = len(old_raw)
    if dry_run:
        log.info("Purge (dry run) would remove: %s", stats)
        return stats

    old_notifs = con.execute("SELECT path FROM notifications WHERE created < ?", (notif_cut,)).fetchall()
    con.execute("DELETE FROM notifications WHERE created < ?", (notif_cut,))
    con.execute("DELETE FROM services WHERE last_seen < ?", (svc_cut,))
    stats["contacts"] = con.execute(
        "DELETE FROM contacts WHERE id NOT IN (SELECT contact_id FROM services WHERE contact_id IS NOT NULL)"
    ).rowcount
    con.commit()
    con.execute("VACUUM")
    for p in old_raw:
        p.unlink(missing_ok=True)
    for row in old_notifs:
        if row["path"]:
            from pathlib import Path

            Path(row["path"]).unlink(missing_ok=True)
    audit.append(cfg.audit_path, "purge", **stats)
    log.info("Purged: %s", stats)
    return stats
