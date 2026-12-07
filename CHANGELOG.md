# Changelog

## 0.4.2 (2026-12-07)

### Added
- `scadawatch compare A B`: two scopes side by side (database files or config.yaml paths). Every metric
  counts likely real installations, with what the decoy check removed shown next to it in brackets.
  It adds percentages, protocol mix and device families, and the output contains no addresses.
  `--name-a FI --name-b RU` labels the columns.

## 0.4.1 (2026-12-07)

A run for Russia showed v0.4's decoy check missing obvious honeypots: rented servers at
regional hosting providers that weren't in the hosting list, running templates whose banners
differed slightly from each other.

### Added
- Hosting providers recognised from the **organisation or ISP name** (`decoys.hosting_name_pattern`:
  host, server, cloud, VPS, data centre…), plus Russian and Eastern European hosting ASNs (Servers.com,
  Beget, ALEXHOST, Selectel, Timeweb, REG.RU, Yandex Cloud, FirstVDS, Hostkey, Aeza).
- **Serial-number clones:** the same S7 serial number on several hosts, even when other banner
  fields differ. Only a hash of the serial is stored.
- **Profile clones:** three or more multi-protocol hosts with identical protocols, ports, device models
  and firmware (`decoys.profile_clone_min_hosts`). This catches templates deployed with randomised serials.
- `scadawatch reparse`: re-reads a run's stored raw banners with the current rules, without new
  Shodan queries. Follow it with `score` and `map`.

## 0.4.0 (2026-12-06)

The first real map put rented servers at the top: hosts in Hetzner and UpCloud with identical
Modbus + S7 profiles, which is the pattern of honeypot templates and research sensors, not plants.

### Added
- **Decoy assessment** (`decoys.py`, `rules.yaml` `decoys`), with three signals for a likely decoy:
  an identical S7 banner, serial number included, on several hosts; a software server or honeypot
  framework; or a protocol combination typical of honeypot templates (e.g. Modbus + S7) on one
  data-centre server. Likely decoys are scored P3 and the reason gives the priority they would
  otherwise have (`filters.demote_decoys: false` keeps the priority and only labels them).
- **Hosting labels** from Shodan's `cloud` field, or a list of hosting ASNs in `rules.yaml`. Hosting
  alone is only a label: a single device in a data centre can be a real remote-access gateway.
- Map: "likely decoy" and provider badges, a notice on each host page, a "likely decoys" summary
  card, and a filter that by default hides likely decoys. CSV columns `hosting` and `likely_decoy`;
  decoy count in the run summary.
- Packaging and project metadata for a public release: PyPI fields (authors, URLs, keywords,
  classifiers, SPDX licence), `SECURITY.md` and `CONTRIBUTING.md`.

## 0.3.1 (2026-12-06)

### Fixed
- S7 endpoints that answer without disclosing any identity were counted as identified Siemens devices.

## 0.3.0 (2026-12-06)

Shodan rarely assigns CVEs to ICS banners, so the first real run (Finland, Modbus and S7) found
none, although the banners named their devices and firmware. scadawatch now reads those
identities and matches them against NVD itself.

### Added
- **Device identity from banners:** Siemens S7 order number, CPU model and firmware; Modbus
  "Device Identification" vendor, model and revision. Shown per service in the map and the CSV.
- **CVE matching by firmware version:** `identities` rules in `rules.yaml` map a device to NVD product
  CPEs. scadawatch fetches each product's CVEs once (cached), compares the firmware with NVD's
  vulnerable ranges, and labels every link: *firmware in vulnerable range*, *all versions affected*,
  or *possible: version unknown* (shown but not scored). Rules ship for SIMATIC S7-300/400/1200/1500,
  Modicon M340 CPUs and communication modules, Phoenix Contact CHARX SEC and Danfoss AK-SM 800A.
- "Possible CISA KEV" reasons for KEV CVEs whose version could not be compared.
- **IEC 61850 MMS** protocol (substation automation, port 102).
- **IT-service guard:** SSH, HTTP, FTP, mail and similar services on ICS ports are dropped even when
  Shodan's scan module says otherwise, and counted in the run summary.
- **Simulator detection** (Pymodbus, Conpot, ModbusPal, GasPot, diagslave), labelled in the map.
- `--query NAME` (repeatable) for `estimate`, `collect` and `run`.
- `init --rules` refreshes rules.yaml to the latest template and keeps a `.bak`. An older rules.yaml
  without the new sections uses the built-in defaults.

### Changed
- A query that fails (for example a filter your Shodan plan doesn't allow) no longer stops the run;
  it is logged and the other queries continue.
- `tag:ics` is commented out in the default config: searching with it needs a Corporate API plan.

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
