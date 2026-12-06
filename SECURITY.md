# Security policy

This policy is about vulnerabilities **in scadawatch itself** — the code in
this repository. For how to handle the exposed systems scadawatch *finds*, see
[RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

## Reporting a vulnerability

Please report security issues privately, not in a public issue.

- Use GitHub's **"Report a vulnerability"** (Security → Advisories) on this
  repository, or
- open a regular issue that says only that you have a security report and asks
  for a private channel — do not include details in it.

Please include, where you can: the version or commit, how to reproduce it, and
the impact you see. A proof of concept helps but is not required.

## What to expect

This is a small, single-maintainer project, so responses are best-effort rather
than bound to a fixed SLA. In practice:

- acknowledgement of a report within about a week;
- an assessment and, where a fix is warranted, a patch on a best-effort basis;
- credit in the release notes if you would like it.

## Scope

In scope: the scadawatch code — for example HTML/report injection in a
generated map, a path-traversal or write outside the working directory, unsafe
handling of feed or RDAP data, or a crash triggered by crafted banner text.

Out of scope: vulnerabilities in the devices scadawatch reports on (that is what
the tool exists to surface); issues in the upstream data sources (Shodan, NVD,
CISA, FIRST, MITRE, Exploit-DB, Metasploit, nomi-sec); and anything that needs a
Shodan plan the tool does not assume.
