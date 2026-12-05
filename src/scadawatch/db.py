"""SQLite state: services seen, their CVEs, CVE intelligence and run history."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started TEXT NOT NULL,
  finished TEXT,
  scope TEXT,
  banners INTEGER DEFAULT 0,
  services INTEGER DEFAULT 0,
  credits_est INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  transport TEXT NOT NULL DEFAULT 'tcp',
  protocol TEXT,
  confidence TEXT,
  unauthenticated INTEGER DEFAULT 0,
  product TEXT,
  version TEXT,
  org TEXT,
  isp TEXT,
  asn TEXT,
  hostnames TEXT,
  country TEXT,
  city TEXT,
  shodan_ts TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  last_run_id INTEGER,
  fingerprint TEXT,
  status TEXT,                 -- new | changed | escalated | unchanged
  priority TEXT,
  reasons TEXT,
  notified_at TEXT,            -- set by the notify stage (v0.2)
  UNIQUE (ip, port, transport)
);

CREATE TABLE IF NOT EXISTS service_cves (
  service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  cve TEXT NOT NULL,
  cvss REAL,
  PRIMARY KEY (service_id, cve)
);

CREATE TABLE IF NOT EXISTS cve_intel (
  cve TEXT PRIMARY KEY,
  kev INTEGER DEFAULT 0,
  kev_date_added TEXT,
  kev_ransomware INTEGER DEFAULT 0,
  epss REAL,
  epss_percentile REAL,
  exploitdb INTEGER DEFAULT 0,
  metasploit INTEGER DEFAULT 0,
  updated TEXT
);

CREATE INDEX IF NOT EXISTS ix_services_run ON services(last_run_id);
CREATE INDEX IF NOT EXISTS ix_service_cves_cve ON service_cves(cve);
"""


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.executescript(SCHEMA)
    con.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),)
    )
    con.commit()
    return con


def latest_run_id(con: sqlite3.Connection) -> int | None:
    row = con.execute("SELECT MAX(id) AS id FROM runs WHERE finished IS NOT NULL").fetchone()
    return row["id"] if row and row["id"] is not None else None
