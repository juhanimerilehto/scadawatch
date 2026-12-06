# Contributing

Thanks for looking. scadawatch is a small, focused tool; the most useful
contributions are new device rules and protocol coverage, not large rewrites.

## Setup

```sh
pip install -e ".[dev]"
ruff check src tests
pytest -q            # fully offline: Shodan, NVD, the PoC index and RDAP are faked
```

CI runs this on Windows and Linux with Python 3.10, 3.12 and 3.13. Keep both
`ruff check` and `pytest` green, and add a test for any behaviour change — the
suite uses fakes, so you never need network access or API keys.

## Good first contributions

- **A new device family for firmware→CVE matching.** Add an `identities` rule in
  `src/scadawatch/templates/rules.yaml`: the vendor prefix, a regex on the model
  or order number, and the NVD product CPE names (find them at
  nvd.nist.gov/products/cpe/search). Devices without a rule still show their
  identity; a rule is what lets a banner version be compared to NVD's ranges.
- **A protocol or a priority/threat rule.** Protocol classification and the
  ATT&CK-for-ICS mapping live in `rules.yaml` too, as transparent rules.
- **A hosting/decoy signal** under `decoys` in `rules.yaml`.

Rules-only changes usually need no Python. If you touch classification or
scoring, add or extend a test in `tests/`.

## Ground rules

- **Stay passive.** scadawatch reads existing scan data and public indexes; it
  must never connect to, probe or authenticate against a discovered device, and
  must never download or run exploit code. See
  [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md). PRs that add active scanning or
  exploitation will be declined.
- **Never commit findings or real data.** No maps, host lists, databases, or a
  `config.yaml`/`rules.yaml` carrying real scopes or addresses — `.gitignore`
  already excludes these. Tests use documentation-range addresses only.
- Keep secrets in environment variables, never in code or config in the repo.

## Pull requests

Branch, keep the change focused, and note it under the top of
[CHANGELOG.md](CHANGELOG.md). For anything security-sensitive in scadawatch
itself, see [SECURITY.md](SECURITY.md) before opening a public PR.
