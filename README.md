# scadawatch

Passive finder for internet-exposed ICS/SCADA services in a defined scope (country, ASN or
network). It ranks them with CISA KEV, FIRST EPSS, CVSS and public-exploit signals, so the
owners can be notified.

**Passive only.** The tool talks to the Shodan API and downloads public feeds. It never connects
to a discovered host, and it never downloads exploit code: Exploit-DB and Metasploit are read as
metadata indexes, used only to answer "does a public exploit exist for this CVE?".

```
config.yaml ─► collect (Shodan) ─► feeds (KEV, EPSS, Exploit-DB, MSF) ─► score (P1–P3) ─► report (CSV + summary)
                      └──────────────── SQLite: services, CVEs, intel, runs ────────────────┘
```

## Install (Windows, conda, PowerShell)

```powershell
conda env create -f environment.yml
conda activate scadawatch
mkdir C:\scadawatch-work; cd C:\scadawatch-work
scadawatch init                      # writes config.yaml and rules.yaml here
$env:SHODAN_API_KEY = "<your key>"   # or set it permanently in the user environment
```

Then edit `shodan.scope` in `config.yaml`, for example `country:FI` or `asn:AS1759`.

## Use

```powershell
scadawatch estimate        # free: result counts and query-credit cost per query
scadawatch run             # feeds + collect + score + report

# Override the scope for one run without editing config.yaml:
scadawatch estimate --scope "asn:AS1759"
scadawatch run --scope "country:SE"
```

Each run records its scope in the database and in the summary. For scopes you use
regularly, keep one config per scope and pick it with `-c`, e.g.
`scadawatch -c configs\fi-telia.yaml run`.

Or run the stages one at a time: `feeds`, `collect`, `score`, `report`. `report --all` includes
unchanged services, and `--run N` reports an earlier run.

The output goes to `data/out/`:

- `runNNNNN_actionable.csv`: services that are **new**, **changed** (protocol, product, version
  or CVEs differ) or **escalated** (same banner, but new intel raised the priority). Unchanged
  services are left out, so repeated runs don't produce repeated notifications.
- `runNNNNN_summary.md`: totals, protocols, findings per network owner (ASN and organisation),
  the KEV CVEs seen, and how many services disappeared since the previous run.

Raw Shodan banners are kept in `data/raw/` as gzipped JSONL, so a run can be re-scored later
without spending credits.

## Priorities (`rules.yaml`)

| Level | Rule (first match wins) |
| --- | --- |
| P1 | Any matched CVE is in CISA KEV, **or** a public exploit/Metasploit module exists and the protocol has no authentication |
| P2 | EPSS ≥ 0.10, **or** CVSS ≥ 9.0, **or** an unauthenticated control protocol is exposed even without a CVE |
| P3 | Any other exposed ICS service |

Protocols are classified from the Shodan scan module (high confidence). If no module is
present, the port is used (low confidence), but only for protocols with `port_fallback: true`.
If Shodan names a non-ICS module (such as `https` on port 502), the banner is dropped.
Thresholds, protocols and ports are all set in `rules.yaml`.

## Guard rails

- **Scope required:** an empty `shodan.scope` stops the run unless `allow_global: true` is set.
- **Credit budget:** `count()` costs nothing. The run stops if the estimated credits exceed
  `max_query_credits` or the credits left on the account. Override with `--force`.
- **No secrets in files:** the API key is read only from the environment variable named in the config.
- **Dry run:** v0.1 sends nothing. Notification comes in v0.2, behind a human review step.

## Notes

- CVEs come from Shodan's `vulns` field. Whether you get it depends on your Shodan plan, and it
  is version-based inference, not verification. State that in any notification.
- `tag:ics` overlaps with the port queries. If your plan supports it, you can drop most port
  queries to save credits.
- Before sending anything, check Shodan's licence terms for this use, and coordinate with
  NCSC-FI (Kyberturvallisuuskeskus). IP addresses can be personal data under GDPR.
- EPSS data: FIRST, https://www.first.org/epss (attribution requested).

## Roadmap

- **v0.2:** RDAP abuse contacts, grouped notification drafts with CWE mitigations from the MITRE
  CWE XML, `notify --send` behind review, a retention purge
- **v0.3:** NVD enrichment for CVSS gaps, scheduling (Windows Task Scheduler or cron)
- **Optional:** a small MCP server over the SQLite results, for interactive agent triage

## Tests

```powershell
pytest -q     # offline: a fake Shodan client and sample feeds
```
