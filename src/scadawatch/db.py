"""SQLite state with versioned migrations.

Tables: runs, services, service_cves, cve_intel (feeds), cve_nvd (NVD), exploits and poc_fetch
(known exploits), contacts (RDAP owner information).
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

V1 = """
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
  status TEXT,
  priority TEXT,
  reasons TEXT,
  notified_at TEXT,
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

V2 = """
ALTER TABLE runs ADD COLUMN honeypots INTEGER DEFAULT 0;
ALTER TABLE services ADD COLUMN contact_id INTEGER REFERENCES contacts(id);
ALTER TABLE cve_intel ADD COLUMN kev_name TEXT;

CREATE TABLE IF NOT EXISTS cve_nvd (
  cve TEXT PRIMARY KEY,
  cvss REAL,
  cvss_version TEXT,
  severity TEXT,
  vector TEXT,
  cwes TEXT,               -- space-separated CWE ids, e.g. 'CWE-306 CWE-287'
  description TEXT,
  advisories TEXT,         -- newline-separated vendor advisory URLs
  published TEXT,
  status TEXT,             -- found | not_found
  fetched TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_version INTEGER NOT NULL,
  start_hex TEXT NOT NULL,   -- network start, 32 hex chars, so v4 and v6 compare as text
  end_hex TEXT NOT NULL,
  cidr TEXT,
  handle TEXT,
  name TEXT,
  country TEXT,
  abuse_email TEXT,
  source TEXT,               -- RDAP base URL
  fetched TEXT NOT NULL,
  UNIQUE (ip_version, start_hex, end_hex)
);

-- Known exploits per CVE, metadata only: Exploit-DB entries, Metasploit modules, GitHub PoC repos.
CREATE TABLE IF NOT EXISTS exploits (
  cve TEXT NOT NULL,
  source TEXT NOT NULL,      -- exploitdb | metasploit | github
  ref TEXT NOT NULL,         -- EDB id, module fullname, or repo full_name
  title TEXT,
  kind TEXT,                 -- EDB type / MSF module type
  platform TEXT,
  published TEXT,
  verified INTEGER,          -- EDB verified flag
  rank TEXT,                 -- MSF rank (excellent..manual)
  stars INTEGER,             -- GitHub stars
  url TEXT,
  PRIMARY KEY (cve, source, ref)
);

-- GitHub PoC index lookups (one per CVE), so absent results are cached too.
CREATE TABLE IF NOT EXISTS poc_fetch (
  cve TEXT PRIMARY KEY,
  total INTEGER NOT NULL,
  fetched TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_contacts_range ON contacts(ip_version, start_hex, end_hex);
CREATE INDEX IF NOT EXISTS ix_exploits_cve ON exploits(cve);
"""

V3 = """
-- Device identity parsed from the banner (S7 order number and firmware, Modbus device id, ...)
ALTER TABLE services ADD COLUMN device_vendor TEXT;
ALTER TABLE services ADD COLUMN device_model TEXT;
ALTER TABLE services ADD COLUMN device_order TEXT;
ALTER TABLE services ADD COLUMN firmware TEXT;
ALTER TABLE services ADD COLUMN identity TEXT;          -- matched identity rule, e.g. 'Siemens SIMATIC S7-1200'
ALTER TABLE services ADD COLUMN simulator INTEGER DEFAULT 0;

-- Where a CVE link came from and how strong it is
ALTER TABLE service_cves ADD COLUMN source TEXT DEFAULT 'shodan';   -- shodan | banner
ALTER TABLE service_cves ADD COLUMN match TEXT DEFAULT 'shodan';    -- shodan | version | all_versions | product_only
ALTER TABLE service_cves ADD COLUMN cpe TEXT;

ALTER TABLE runs ADD COLUMN non_ics INTEGER DEFAULT 0;

-- CVEs per product CPE from NVD, with the version criteria that apply to that product
CREATE TABLE IF NOT EXISTS cpe_cves (
  product TEXT NOT NULL,        -- e.g. cpe:2.3:o:siemens:simatic_s7-1200_cpu_firmware
  cve TEXT NOT NULL,
  criteria TEXT NOT NULL,       -- JSON list of {version, start_incl, start_excl, end_incl, end_excl}
  PRIMARY KEY (product, cve)
);
CREATE TABLE IF NOT EXISTS cpe_fetch (
  product TEXT PRIMARY KEY,
  total INTEGER NOT NULL,
  fetched TEXT NOT NULL
);
"""

V4 = """
-- Decoy signals: is this a real installation, or a honeypot / lab / research sensor?
ALTER TABLE services ADD COLUMN hosting TEXT;        -- data-centre provider (Shodan cloud field or hosting ASN)
ALTER TABLE services ADD COLUMN banner_hash TEXT;    -- hash of the banner text, for clone detection
ALTER TABLE services ADD COLUMN decoy TEXT;          -- why it is likely a decoy, or NULL
ALTER TABLE runs ADD COLUMN decoys INTEGER DEFAULT 0;
"""

V5 = """
ALTER TABLE services ADD COLUMN serial_hash TEXT;    -- hash of the device serial number (S7), for clone detection
"""

MIGRATIONS = [V1, V2, V3, V4, V5]
SCHEMA_VERSION = len(MIGRATIONS)


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def days_ago(days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def _version(con: sqlite3.Connection) -> int:
    has_meta = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'"
    ).fetchone()
    if not has_meta:
        return 0
    row = con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
    return int(row[0]) if row else 0


def migrate(con: sqlite3.Connection) -> int:
    current = _version(con)
    for i, script in enumerate(MIGRATIONS[current:], start=current + 1):
        with con:
            con.executescript(script)
            con.execute(
                "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(i),),
            )
    return _version(con)


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    migrate(con)
    return con


def latest_run_id(con: sqlite3.Connection) -> int | None:
    row = con.execute("SELECT MAX(id) AS id FROM runs WHERE finished IS NOT NULL").fetchone()
    return row["id"] if row and row["id"] is not None else None
