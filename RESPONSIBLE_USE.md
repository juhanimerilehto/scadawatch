# Responsible use

scadawatch exists to get exposed industrial systems off the internet. These rules keep it on
that side of the line.

## What the tool does and does not do

- It **reads** Shodan's existing scan data and public vulnerability feeds.
- It **does not** connect to, probe, log in to or "verify" any discovered device. Under Finnish law
  (rikoslaki 38:8), and similar laws elsewhere, accessing someone else's system without permission
  is a crime whatever the intent. Fragile PLCs can also crash when probed.
- It **does not** download exploit code. Exploit-DB and Metasploit are read as CVE indexes only,
  to answer "is there a public exploit?".

Do not add active scanning or exploitation to this tool. Testing a system the owner has asked you
to test is a separate engagement, with written authorisation and a different tool.

## Before you send anything

1. **Shodan terms:** check that your Shodan licence allows this use.
2. **Coordinate:** in Finland, NCSC-FI (Kyberturvallisuuskeskus) already notifies network
   operators about vulnerable services. Talk to them first so that you complement their work
   instead of duplicating it. They may prefer to receive your findings and route them themselves.
3. **Identify yourself honestly** in `notify.sender_*`, give a working reply address, and honour
   requests to stop.
4. **Read every draft.** Vulnerabilities are inferred from version strings, so false positives
   happen.

## Personal data (GDPR)

IP addresses, hostnames and abuse contacts can be personal data.

- Keep the scope and the collected fields to what the notification needs.
- Set `retention` periods and run `scadawatch purge` regularly.
- Store the working folder on an encrypted disk, and don't publish raw outputs.
- Share findings only with the affected network owner, or with a CERT.

## Publishing results

Aggregate statistics (counts by protocol, sector or region) are fine to publish. Never publish
lists of vulnerable addresses, or details that identify a specific unpatched organisation.
