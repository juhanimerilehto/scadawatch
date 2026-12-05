# scadawatch

Finds internet-exposed industrial control systems (ICS/SCADA) in a scope you define, ranks them
by how urgently they need fixing, and drafts notifications for the network owners. Nothing is
sent until a person has read and approved each message.

**Passive by design.** scadawatch reads Shodan's existing scan data and public vulnerability
feeds. It never connects to a discovered device, never logs in, and never downloads exploit code.
See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

```mermaid
flowchart LR
    subgraph ext[External, read-only]
        SH[Shodan API]
        F[CISA KEV · FIRST EPSS<br/>Exploit-DB · Metasploit · CWE]
        NVD[NIST NVD]
        RD[RDAP registries]
    end
    C[1 collect] --> S[2 score] --> R[3 report] --> K[4 contacts] --> D[5 draft]
    D --> H{human review}
    H -- approved --> M[6 send]
    SH --> C
    F --> S
    NVD --> S
    RD --> K
    DB[(SQLite state<br/>+ audit log)] -.- C & S & R & K & D & M
```

| Stage | Command | What it does |
|---|---|---|
| Collect | `collect` | Runs scoped Shodan queries within a credit budget, classifies ICS protocols, drops honeypots, tracks new / changed / unchanged services |
| Score | `score` | Adds CISA KEV, EPSS and public-exploit signals from offline feeds, plus CVSS, CWE and vendor advisories from NVD; assigns P1–P3 |
| Report | `report` | Writes a CSV of actionable findings and a Markdown summary grouped by network owner |
| Contacts | `contacts` | Finds each network's abuse address through RDAP, with one cached lookup per network |
| Draft | `notify draft` | Writes one bilingual (Finnish/English) `.eml` per recipient with the findings attached as CSV, plus `review.csv` |
| Send | `notify send` | Sends only the rows you marked approved, records each in SQLite, and appends to the hash-chained audit log |

`scadawatch run` runs everything up to and including the drafts. It never sends.

## Install (Windows, conda, PowerShell)

```powershell
git clone https://github.com/juhanimerilehto/scadawatch
cd scadawatch
conda env create -f environment.yml
conda activate scadawatch

mkdir C:\scadawatch-work; cd C:\scadawatch-work
scadawatch init          # writes config.yaml, rules.yaml, notify_template.txt
```

Set the keys once for your user. They are read only from environment variables and never
written to any file:

```powershell
[Environment]::SetEnvironmentVariable("SHODAN_API_KEY", "<key>", "User")
[Environment]::SetEnvironmentVariable("NVD_API_KEY", "<key>", "User")       # optional, 10x faster NVD
# only when you start sending:
[Environment]::SetEnvironmentVariable("SMTP_HOST", "smtp.example.fi", "User")
[Environment]::SetEnvironmentVariable("SMTP_USER", "<user>", "User")
[Environment]::SetEnvironmentVariable("SMTP_PASSWORD", "<password>", "User")
```

| Key | Needed for | Where to get it |
|---|---|---|
| `SHODAN_API_KEY` | collect, estimate, run | account.shodan.io. A paid plan is needed for search filters; `tag:ics` and CVE data depend on your plan. |
| `NVD_API_KEY` | faster NVD enrichment (optional) | nvd.nist.gov/developers/request-an-api-key |
| `SMTP_*` | `notify send` only | your mail provider |

In `config.yaml`, set `shodan.scope` and the `notify.sender_*` fields.

## A typical cycle

```powershell
scadawatch estimate                 # free: result counts and credit cost
scadawatch run                      # collect, score, report, contacts, drafts
scadawatch status                   # runs, priorities, notifications, caches, audit state
```

Then review:

1. Open `data\out\runNNNNN_summary.md` for the overview.
2. Open each `.eml` in `data\out\notify\runNNNNN\`. Outlook opens them directly, and you can edit
   them. Changing the `To:` line makes `send` skip that draft as a safety measure.
3. In `review.csv`, put `yes` in the `approve` column of the rows to send. Files that Excel saves
   with `;` separators also work.

```powershell
scadawatch notify send --review data\out\notify\run00001\review.csv --dry-run   # check, send nothing
scadawatch notify send --review data\out\notify\run00001\review.csv             # asks before sending
scadawatch audit                                                                 # verify the log
```

Each service is notified once. It is notified again only when its priority rises (for example,
a CVE is added to KEV), which overrides the cooldown, or when it changed and `cooldown_days` has
passed. `unrouted.csv` lists services with no recipient yet. Set `contacts.fallback_email`
(for example your national CERT's reporting address) or add an override to route them.

### Other scopes

```powershell
scadawatch run --scope "asn:AS1759"              # one run, one ASN
scadawatch -c configs\se.yaml run                # a config (and database) per recurring scope
```

Use one database per recurring scope. The report's "not seen since the previous run" count
compares against the last run in the same database.

## Priorities

Priorities are set in `rules.yaml`, and the first rule that matches wins:

| Level | Rule |
|---|---|
| **P1** | A matched CVE is in CISA KEV, **or** a public exploit or Metasploit module exists and the protocol has no authentication |
| **P2** | EPSS ≥ 0.10, **or** CVSS ≥ 9.0 (NVD score preferred over Shodan's), **or** an unauthenticated control protocol is exposed |
| **P3** | Any other exposed ICS service |

Protocols are identified by Shodan's scan module (high confidence) and, for selected protocols,
by port alone (low confidence). If Shodan names a non-ICS module, such as `https` on port 502,
the banner is dropped. `rules.yaml` covers Modbus, S7, DNP3, IEC-104, BACnet, EtherNet/IP,
Niagara Fox, OPC UA, CODESYS, PCWorx, ProConOS, MELSEC, Omron FINS, HART-IP, Red Lion Crimson,
GE SRTP and Unitronics PCOM.

## Guard rails

- **Scope required:** the run stops on an empty scope unless `allow_global: true` is set.
- **Credit budget:** `count()` is free. The run stops if the estimated credits exceed
  `max_query_credits` or the credits left on the account. Override with `--force`.
- **Human approval:** drafts are only files. `send` needs an explicit `yes` per row, then a
  confirmation, and it refuses a draft whose recipient was changed after drafting.
- **Audit:** every draft, send, failure and purge is appended to `data/audit.jsonl`. Each entry
  includes the hash of the previous one, so `scadawatch audit` detects edits and deletions.
- **Data minimisation:** `scadawatch purge` removes services, raw banners and notification
  records past the `retention` periods.

## Scheduling

Weekly on Monday at 06:40 with Windows Task Scheduler. It drafts only; you review and send.

```powershell
$action  = New-ScheduledTaskAction -Execute "cmd.exe" `
  -Argument '/c conda run -n scadawatch scadawatch -c C:\scadawatch-work\config.yaml run >> C:\scadawatch-work\run.log 2>&1'
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 06:40
Register-ScheduledTask -TaskName "scadawatch weekly" -Action $action -Trigger $trigger
```

## Data sources

Shodan (shodan.io), CISA Known Exploited Vulnerabilities, FIRST EPSS (first.org/epss,
attribution requested), Exploit-DB and Metasploit module metadata (CVE references only), MITRE
CWE, NIST NVD, and IANA/RIR RDAP. Vulnerabilities are inferred from the software versions Shodan
reports, so they can be wrong. Notifications say this.

## Development

```powershell
pip install -e ".[dev]"
ruff check src tests
pytest -q          # offline: fake Shodan, NVD, RDAP and SMTP
```

CI runs the tests on Windows and Linux with Python 3.10, 3.12 and 3.13. Changes are listed in
[CHANGELOG.md](CHANGELOG.md).
