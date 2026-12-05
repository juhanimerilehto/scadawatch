# Responsible use

scadawatch maps security gaps in internet-exposed industrial systems so that they can be closed.
These rules keep it on the defensive side of the line.

## What the tool does and does not do

- It **reads** Shodan's existing scan data and public vulnerability and exploit indexes.
- It **does not** connect to, probe, log in to or "verify" any discovered device. Under Finnish law
  (rikoslaki 38:8), and similar laws elsewhere, accessing someone else's system without permission
  is a crime whatever the intent. Fragile PLCs can also crash when probed.
- It **does not** download, clone or run exploit code. Exploit-DB, Metasploit and the GitHub PoC
  index are read as metadata (titles, links, dates) so the analyst can judge how exposed a host is.
- It **does not** contact anyone. What to do with a finding, and whom to tell, is the analyst's
  decision and a separate process.

Do not add active scanning or exploitation to this tool. Testing a system the owner has asked you
to test is a separate engagement, with written authorisation and a different tool.

## Handling the output

A vulnerability map is a list of unpatched systems with the exploits that work against them.
Treat it as confidential.

- Keep the working folder on an encrypted disk and share maps only with people who need them,
  such as the affected owner or a CERT.
- Never publish host lists, maps or raw outputs. Aggregate statistics (counts by protocol, sector
  or region) are fine.
- GitHub "PoC" repositories are unverified, and some are fake or malware. Never run them.
- Vulnerabilities are inferred from version strings, so false positives happen. Check before acting.

## Before sharing findings

1. **Shodan terms:** check that your Shodan licence allows your use.
2. **Coordinate:** in Finland, NCSC-FI (Kyberturvallisuuskeskus) already notifies network operators
   about vulnerable services. Talk to them so that you complement their work instead of
   duplicating it.

## Personal data (GDPR)

IP addresses, hostnames and abuse contacts can be personal data. Keep the scope and the collected
fields to what the analysis needs, set `retention` periods, and run `scadawatch purge` regularly.
