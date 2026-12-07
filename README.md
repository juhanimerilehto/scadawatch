# scadawatch

Finds internet-exposed industrial control systems (ICS/SCADA) in a scope you define, and builds
a vulnerability map for each host. The map covers what is exposed, which known vulnerabilities
affect it, which public exploits exist for them, and which attack techniques the exposure makes
possible.

It covers finding and presenting the security gaps. Contacting owners and planning fixes are
separate processes, left to the analyst.

**Passive by design.** scadawatch reads Shodan's existing scan data and public vulnerability
and exploit indexes. It never connects to a discovered device, never logs in, and never downloads
exploit code. See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

![Map index](docs/map-index.png)

## What each host's map contains

| Section | Content | Source |
|---|---|---|
| Host and owner | Organisation, ISP, ASN, location, hostnames, first/last seen; the registered network, range, registry and abuse contact | Shodan, RDAP |
| Exposed services | Port, protocol, product and version, detection confidence, and what the protocol itself allows without any CVE (e.g. *Modbus: any client can write coils and registers*) | Shodan, `rules.yaml` |
| Device identity | Vendor, model, Siemens order number and firmware read from the banner itself | Banner text, `rules.yaml` |
| Vulnerabilities | Every matched CVE, labelled by how it was matched (Shodan, firmware in NVD's vulnerable range, all versions affected, or possible with the version unknown), with CVSS score and vector in plain words, CWE weakness, description and vendor references | Shodan, NIST NVD, MITRE CWE |
| Exploitation status | CISA KEV listing (date, name, known ransomware use) and EPSS probability with its percentile | CISA, FIRST |
| Known exploits | Exploit-DB entries (type, platform, verified), Metasploit modules (type, rank, disclosure date), GitHub PoC repositories (most-starred, with the total, marked unverified) | Exploit-DB, Metasploit, nomi-sec PoC-in-GitHub |
| Threat vectors | MITRE ATT&CK for ICS techniques the exposure enables, each with the evidence that triggered it | Heuristic mapping in `rules.yaml` |
| Attack patterns | MITRE CAPEC patterns linked to the host's weaknesses, with likelihood and severity | MITRE CWE→CAPEC |

![Service detail](docs/map-service.png)

Output for each run goes to `data/out/map/runNNNNN/`:

- `index.html`: all hosts, sorted by priority, with a filter box
- `hosts/<ip>.html`: one self-contained page per host, which works offline and has no external assets
- `hosts/<ip>.json` and `map.json`: the same data, for other systems such as a mitigation workflow

## Pipeline

```mermaid
flowchart LR
    SH[Shodan API] --> C[collect]
    F[KEV · EPSS · Exploit-DB<br/>Metasploit · CWE · CAPEC] --> S[score]
    NVD[NIST NVD] --> S
    POC[GitHub PoC index] --> S
    RD[RDAP registries] --> K[contacts]
    C --> S --> K --> R[report] --> M[map]
    DB[(SQLite state<br/>+ audit log)] -.- C & S & K & R & M
```

| Command | What it does |
|---|---|
| `estimate` | Free count of results and query-credit cost per query |
| `collect` | Runs scoped Shodan queries within a credit budget, classifies ICS protocols, drops honeypots, and tracks new / changed / unchanged services |
| `score` | Adds KEV, EPSS and exploit details from offline feeds, CVSS/CWE/references from NVD, and GitHub PoC metadata; assigns P1–P3 |
| `contacts` | Looks up network owners through RDAP, one cached query per network |
| `report` | CSV of new, changed or escalated findings, plus a Markdown summary by network owner |
| `map` | Writes the per-host vulnerability map (HTML and JSON); `--ip` limits it to one host |
| `run` | All of the above in order |
| `compare` | Two scopes side by side: real installations, with likely decoys kept apart |
| `status`, `audit`, `purge`, `feeds`, `init` | Overview, audit-log verification, retention, feed refresh, templates (`init --rules` refreshes rules.yaml only) |

## Install (Windows, conda, PowerShell)

```powershell
git clone https://github.com/juhanimerilehto/scadawatch
cd scadawatch
conda env create -f environment.yml
conda activate scadawatch

mkdir C:\scadawatch-work; cd C:\scadawatch-work
scadawatch init          # writes config.yaml and rules.yaml
[Environment]::SetEnvironmentVariable("SHODAN_API_KEY", "<key>", "User")
[Environment]::SetEnvironmentVariable("NVD_API_KEY", "<key>", "User")   # optional, about 10x faster NVD
```

| Key | Needed for | Where to get it |
|---|---|---|
| `SHODAN_API_KEY` | estimate, collect, run | account.shodan.io. A paid plan is needed for search filters; the `tag:ics` filter needs a Corporate API plan. |
| `NVD_API_KEY` | faster NVD enrichment (optional) | nvd.nist.gov/developers/request-an-api-key |

Keys are read only from environment variables and are never written to files. Set
`shodan.scope` in `config.yaml`.

## A typical cycle

```powershell
scadawatch estimate                  # check cost first
scadawatch run                       # ends with: Open the map: data\out\map\run00001\index.html
scadawatch run --scope "asn:AS1759"  # another scope for one run
scadawatch run --query modbus --query s7   # only these queries from config.yaml
scadawatch status
```

To compare two scopes, for example two countries, keep each in its own folder and config, then:

```powershell
scadawatch compare config.yaml ru\config.yaml --name-a FI --name-b RU
```

The output counts likely real installations, shows what the decoy check removed in brackets, and
contains no addresses.

Use one database (config) per recurring scope. The change tracking and the "not seen since the
previous run" count compare against the last run in the same database.

## Matching firmware to CVEs

Shodan seldom assigns CVEs to ICS banners, but the banners name the device. S7 banners carry the
Siemens order number and firmware (`6ES7 214-1HG40-0XB0`, `v.4.2.2`), and Modbus devices answer
with vendor, model and revision (`Schneider Electric BMX P34 2020 V2.60`). The `identities` rules in
`rules.yaml` map these to NVD product CPEs. scadawatch fetches each product's CVEs once, caches them,
and compares the firmware against NVD's vulnerable version ranges:

| Label | Meaning | Counts toward priority |
|---|---|---|
| firmware in vulnerable range | The reported version is inside a range NVD marks vulnerable | yes |
| all versions affected | NVD lists the product as vulnerable without a version limit | yes |
| possible: version unknown | Product matches, but the banner gave no comparable version | no; KEV ones are noted in the reasons |

Rules ship for SIMATIC S7-300, S7-400, S7-1200 and S7-1500, Modicon M340 CPUs and communication
modules, Phoenix Contact CHARX SEC and Danfoss AK-SM 800A. To add a device family, add a rule: the
vendor prefix, a regex on the model or order number, and the NVD CPE names. NVD's CPE search
(nvd.nist.gov/products/cpe/search) shows the names. Devices without a rule still get their
identity shown in the map.

## Honeypots, labs and sensors

Many "exposed PLCs" on the internet are honeypots or research sensors, usually on rented servers.
scadawatch checks every host for three signals:

| Signal | Why it matters |
|---|---|
| Same S7 serial number, or identical S7 banner, on several hosts | Real devices have unique serials; honeypot templates repeat them |
| Identical multi-protocol device profile on three or more hosts | A template deployed repeatedly, even with randomised serials |
| Software server or honeypot framework (Pymodbus, Conpot, ...) | The service says what it is |
| Honeypot-style protocol mix (e.g. Modbus + S7) on one data-centre server | Real plants rarely run in data centres, and seldom expose both |

A host with any of these is a likely decoy: it's scored P3 (the reason gives the priority it would
otherwise have) and hidden from the map's default view. A data-centre address alone only adds a
provider label, from Shodan's `cloud` field, `decoys.hosting_asns`, or an organisation name matching
`decoys.hosting_name_pattern` in `rules.yaml`, where you can add local providers. After changing
rules, `scadawatch reparse` re-reads the stored banners without spending Shodan credits.

## Priorities

Priorities are set in `rules.yaml`, and the first rule that matches wins:

| Level | Rule |
|---|---|
| **P1** | A matched CVE is in CISA KEV, **or** a public exploit or Metasploit module exists and the protocol has no authentication |
| **P2** | EPSS ≥ 0.10, **or** CVSS ≥ 9.0 (NVD preferred over Shodan), **or** an unauthenticated control protocol is exposed |
| **P3** | Any other exposed ICS service |

GitHub PoCs are shown but don't raise the priority, because they are unverified.

Protocols covered: Modbus, Siemens S7, IEC 61850 MMS, DNP3, IEC 60870-5-104, BACnet, EtherNet/IP, Niagara Fox,
OPC UA, CODESYS, PCWorx, ProConOS, MELSEC-Q, Omron FINS, HART-IP, Red Lion Crimson, GE SRTP and
Unitronics PCOM. They are identified by Shodan's scan module (high confidence) and, for some, by
port alone (low confidence). If Shodan names a non-ICS module on an ICS port, or the banner is
evidently an IT service (SSH, HTTP, FTP, mail), it is dropped. Software Modbus servers and honeypot
frameworks (Pymodbus, Conpot and others) are labelled as simulators.

The ATT&CK for ICS mapping is a set of transparent, editable rules: a technique applies when
the evidence supports it (no authentication, protocol function, network-exploitable CVE, public
exploit, KEV, CWE class, availability impact). It shows which paths are open, not that any of
them has been used.

## Guard rails

- **Scope required:** the run stops on an empty scope unless `allow_global: true` is set.
- **Credit budget:** the run stops if the estimate exceeds `max_query_credits` or the credits
  left on the account. Override with `--force`.
- **Untrusted input:** banner text is chosen by whoever runs the device. Every value in the HTML
  is escaped, only `http(s)` links are rendered, and each page has a strict Content Security Policy.
- **Audit:** collection runs, maps and purges are appended to `data/audit.jsonl`. Each entry
  includes the hash of the previous one, so `scadawatch audit` detects edits and deletions.
- **Data minimisation:** `scadawatch purge` removes services, raw banners and map folders past
  the `retention` periods.

## Scheduling

Weekly on Monday at 06:40 with Windows Task Scheduler:

```powershell
$action  = New-ScheduledTaskAction -Execute "cmd.exe" `
  -Argument '/c conda run -n scadawatch scadawatch -c C:\scadawatch-work\config.yaml run >> C:\scadawatch-work\run.log 2>&1'
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 06:40
Register-ScheduledTask -TaskName "scadawatch weekly" -Action $action -Trigger $trigger
```

## Data sources

Shodan, CISA Known Exploited Vulnerabilities, FIRST EPSS (attribution requested), NIST NVD, MITRE
CWE, CAPEC and ATT&CK for ICS, Exploit-DB and Metasploit module metadata, nomi-sec PoC-in-GitHub,
and IANA/RIR RDAP. Vulnerabilities are inferred from the versions Shodan reports, so they can be
wrong. Every page says so.

## Development

```powershell
pip install -e ".[dev]"
ruff check src tests
pytest -q          # offline: fake Shodan, NVD, PoC index and RDAP
```

CI runs on Windows and Linux with Python 3.10, 3.12 and 3.13. Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## Licence

MIT, see [LICENSE](LICENSE). The licence covers this code only; each data source keeps its own terms (Shodan, NVD, FIRST EPSS, MITRE, Exploit-DB, Metasploit, nomi-sec).
