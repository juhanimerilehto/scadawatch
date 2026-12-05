# Changelog

## 0.2.0 (2026-12-05)

The focus is now on finding and presenting gaps. Contacting owners and mitigation belong to
separate processes.

### Added
- **Per-host vulnerability map** (`map`): `index.html`, one self-contained HTML page per host, and
  JSON (`hosts/<ip>.json`, `map.json`) for other systems. Pages work offline, escape all
  Shodan-derived text, render only http(s) links, and set a strict Content Security Policy.
- **Known exploits with details:** Exploit-DB entries (type, platform, verified flag), Metasploit
  modules (type, rank, disclosure date, source link), and GitHub PoC repositories from the
  nomi-sec index (top N by stars plus the total, labelled unverified). Metadata only: no exploit
  code is ever downloaded.
- **Threat vectors:** an editable MITRE ATT&CK for ICS mapping in `rules.yaml`. Each technique is
  shown with the evidence that triggered it.
- **Attack patterns:** MITRE CAPEC patterns linked to each CVE's CWE weaknesses, with likelihood
  and severity (CAPEC catalogue added to `feeds`).
- **Protocol notes:** what each ICS protocol inherently exposes, independent of CVEs.
- **CVSS vectors in plain words**, plus KEV vulnerability names and ransomware-use flags.
- **NVD enrichment** (`score`): CVSS v3.x score (preferred over v4.0 and v2), CWE ids and vendor
  references. The API key is optional. Results are cached and the number of lookups per run is capped.
- **RDAP network-owner information** (`contacts`): registry, network, range and abuse contact for
  each host, one cached lookup per network. This is information only; nothing is ever sent.
- Hash-chained audit log (`audit`) of collection runs, maps and purges; retention (`purge`);
  `status`; honeypot filtering; Unitronics PCOM protocol and query.
- Versioned SQLite migrations: v0.1 databases upgrade in place.
- GitHub Actions CI on Windows and Linux, and ruff linting.

### Changed
- Scoring and reports use the NVD CVSS score when available, and fall back to Shodan's.
- `run` now covers feeds, collect, score, contacts, report and map.

### Fixed
- `.gitignore` excluded the packaged `config.yaml` template, which broke `init` from a fresh clone.

## 0.1.0 (2026-12-04)

First release: scoped Shodan collection with a credit budget, protocol classification, KEV, EPSS
and public-exploit signals from offline feeds, P1–P3 scoring, SQLite change tracking, and CSV and
Markdown reports.
