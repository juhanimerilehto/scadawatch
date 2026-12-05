# Changelog

## 0.2.0 (2026-12-05)

### Added
- **NVD enrichment** (`score`): CVSS v3.x score (preferred over v4.0 and v2), CWE ids and vendor
  advisory links per CVE. The API key is optional. Results are cached, re-fetched after
  `nvd.max_age_days`, and capped per run.
- **CWE catalogue** downloaded with the other feeds and parsed offline. Notifications show CWE names.
- **RDAP abuse contacts** (`contacts`): IANA bootstrap to the right registry, one cached lookup per
  network, abuse-role entities preferred. Recipient precedence: override (ASN or CIDR), then RDAP,
  then `fallback_email`.
- **Notifications** (`notify draft`, `notify send`): one bilingual Finnish/English `.eml` per
  recipient with a findings CSV attached, a `review.csv` approval sheet, `unrouted.csv`, `--dry-run`,
  a confirmation prompt, and protection against edited recipients. Rules for cooldown and
  escalation decide when a service is notified again.
- **Hash-chained audit log** (`audit`) covering drafts, sends, failures and purges.
- **Retention** (`purge`) for services, raw banners, notification records and unused contacts.
- `status` command. Honeypot filtering (`filters.drop_honeypots`). Unitronics PCOM protocol and query.
- Versioned SQLite migrations: v0.1 databases upgrade automatically.
- GitHub Actions CI on Windows and Linux, and ruff linting.

### Changed
- Scoring and reports use the NVD CVSS score when available, and fall back to Shodan's.
- `run` now continues to contacts and drafts when `notify.sender_*` is set (it never sends).
  Use `--no-notify` to stop after the report.

## 0.1.0 (2026-12-04)

First release: scoped Shodan collection with a credit budget, protocol classification, KEV, EPSS
and public-exploit signals from offline feeds, P1–P3 scoring, SQLite change tracking, and CSV and
Markdown reports.
