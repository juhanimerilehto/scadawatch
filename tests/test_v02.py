"""v0.2: migrations, NVD, RDAP owner information, honeypots, audit, purge, CLI."""
from __future__ import annotations

import json
import sqlite3

import pytest
from helpers import RUN1, FakeShodan, banner, full_run

from scadawatch import audit, cli, contacts, db, nvd, purge, score

# ---------------------------------------------------------------- helpers

def nvd_cve(cve_id, score, cwe="CWE-306", advisory="https://vendor.example/advisory-1", v4=None):
    metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "baseScore": score, "baseSeverity": "CRITICAL" if score >= 9 else "HIGH",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}
    if v4 is not None:
        metrics["cvssMetricV40"] = [{"type": "Primary", "cvssData": {"baseScore": v4, "baseSeverity": "HIGH"}}]
    return {
        "id": cve_id, "published": "2024-01-01T00:00:00", "metrics": metrics,
        "weaknesses": [{"description": [{"lang": "en", "value": cwe}, {"lang": "en", "value": "NVD-CWE-noinfo"}]}],
        "descriptions": [{"lang": "en", "value": f"Test description for {cve_id}"}],
        "references": [{"url": advisory, "tags": ["Vendor Advisory"]}, {"url": "https://x.example", "tags": []}],
    }


class FakeNvd:
    interval = 0.0

    def __init__(self, scores: dict[str, float]):
        self.scores = scores
        self.calls = []

    def get(self, cve_id):
        self.calls.append(cve_id)
        return nvd_cve(cve_id, self.scores[cve_id]) if cve_id in self.scores else None


class Resp:
    def __init__(self, status, data=None):
        self.status_code = status
        self._data = data
        self.content = json.dumps(data or {}).encode()

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def rdap_answer(start, end, abuse="abuse@example-isp.fi", name="EXAMPLE-NET", typed=True):
    noc_type = {"type": "abuse"} if typed else {}
    ents = [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Oy"]]]},
            {"roles": ["technical"], "vcardArray": ["vcard", [["email", noc_type, "text", "noc@example-isp.fi"]]]}]
    if abuse:
        ents.append({"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"],
                                                                   ["email", {}, "text", abuse]]]})
    return {"handle": "NET-1", "name": name, "country": "FI", "startAddress": start, "endAddress": end,
            "entities": ents}


class FakeHttp:
    BOOT4 = {"services": [[["192.0.0.0/8"], ["https://rdap.example-rir.net/rdap/"]],
                          [["198.0.0.0/8"], ["https://rdap.other-rir.net/"]]]}

    def __init__(self):
        self.calls = []

    def get(self, url, headers=None, **kw):
        self.calls.append(url)
        if url.endswith("ipv4.json"):
            return Resp(200, self.BOOT4)
        if url.endswith("ipv6.json"):
            return Resp(200, {"services": []})
        if "/ip/192.0.2." in url:
            return Resp(200, rdap_answer("192.0.2.0", "192.0.2.255"))
        if "/ip/198.51.100." in url:
            return Resp(200, rdap_answer("198.51.100.0", "198.51.100.255", abuse=None, typed=False))
        return Resp(404)


@pytest.fixture
def ncfg(cfg, monkeypatch):
    cfg.raw["contacts"] = {"delay_seconds": 0, "min_priority": "P2"}
    monkeypatch.setattr(contacts.time, "sleep", lambda s: None)
    return cfg


def pipeline(cfg, results=RUN1, nvd_scores=None):
    con, rid = full_run(cfg, FakeShodan(results))
    if nvd_scores is not None:
        nvd.enrich(cfg, con, rid, client=FakeNvd(nvd_scores))
        score.score_run(con, cfg.rules, rid)
    contacts.resolve(cfg, con, rid, http=FakeHttp())
    return con, rid


# ---------------------------------------------------------------- database

def test_migrates_v1_database(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(db.V1)
    con.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '1')")
    con.execute("INSERT INTO services (ip, port, first_seen, last_seen) VALUES ('192.0.2.1', 502, 'a', 'a')")
    con.commit()
    con.close()
    con = db.connect(path)
    assert con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0] == str(db.SCHEMA_VERSION)
    assert con.execute("SELECT contact_id FROM services").fetchone() is not None
    assert con.execute("SELECT COUNT(*) FROM exploits").fetchone()[0] == 0
    assert con.execute("SELECT COUNT(*) FROM cve_nvd").fetchone()[0] == 0
    db.connect(path)  # idempotent


# ---------------------------------------------------------------- NVD

def test_nvd_parse_prefers_v31_and_vendor_advisories():
    rec = nvd.parse(nvd_cve("CVE-2024-0001", 9.8, v4=8.7))
    assert rec["cvss"] == 9.8 and rec["cvss_version"] == "3.1"
    assert rec["cwes"] == "CWE-306"
    assert rec["advisories"] == "https://vendor.example/advisory-1"
    only_v4 = nvd_cve("CVE-2024-0002", 0)
    only_v4["metrics"] = {"cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 8.7}}]}
    assert nvd.parse(only_v4)["cvss_version"] == "4.0"


def test_nvd_enrich_caches_and_raises_priority(ncfg):
    con, rid = full_run(ncfg, FakeShodan(RUN1))
    # Niagara (P3, Shodan CVSS 6.5) becomes P2 once NVD says 9.8
    client = FakeNvd({"CVE-2022-0001": 9.8, "CVE-2021-22779": 9.1})
    assert nvd.enrich(ncfg, con, rid, client=client) == 4      # 4 distinct CVEs in the run
    score.score_run(con, ncfg.rules, rid)
    row = con.execute("SELECT priority, reasons FROM services WHERE ip='198.51.100.5'").fetchone()
    assert row["priority"] == "P2" and "CVSS 9.8" in row["reasons"]
    assert con.execute("SELECT status FROM cve_nvd WHERE cve='CVE-2019-10929'").fetchone()[0] == "not_found"
    client2 = FakeNvd({})
    assert nvd.enrich(ncfg, con, rid, client=client2) == 0 and client2.calls == []   # all cached


def test_nvd_respects_lookup_limit_and_disable(ncfg):
    con, rid = full_run(ncfg, FakeShodan(RUN1))
    ncfg.raw["nvd"] = {"max_lookups_per_run": 2}
    assert nvd.enrich(ncfg, con, rid, client=FakeNvd({})) == 2
    ncfg.raw["nvd"] = {"enabled": False}
    assert nvd.enrich(ncfg, con, rid, client=FakeNvd({})) == 0


# ---------------------------------------------------------------- honeypots

def test_honeypots_are_dropped(ncfg):
    hp = banner("192.0.2.99", 502, "modbus", "Conpot")
    hp["tags"] = ["ics", "honeypot"]
    results = {"tag:ics": RUN1["tag:ics"] + [hp], "port:502": []}
    con, rid = full_run(ncfg, FakeShodan(results))
    assert con.execute("SELECT COUNT(*) FROM services WHERE ip='192.0.2.99'").fetchone()[0] == 0
    assert con.execute("SELECT honeypots FROM runs WHERE id=?", (rid,)).fetchone()[0] == 1


# ---------------------------------------------------------------- RDAP contacts

def test_abuse_email_prefers_abuse_role():
    assert contacts.abuse_email(rdap_answer("192.0.2.0", "192.0.2.255")) == "abuse@example-isp.fi"
    # without an abuse-role entity, an email typed 'abuse' is used
    assert contacts.abuse_email(rdap_answer("192.0.2.0", "192.0.2.255", abuse=None)) == "noc@example-isp.fi"
    # a plain technical email is never used as an abuse contact
    assert contacts.abuse_email(rdap_answer("192.0.2.0", "192.0.2.255", abuse=None, typed=False)) is None


def test_bootstrap_longest_prefix():
    b = contacts.Bootstrap({"services": [[["192.0.0.0/8"], ["https://a/"]], [["192.0.2.0/24"], ["https://b/"]]]},
                           {"services": []})
    assert b.base_for("192.0.2.5") == "https://b/"
    assert b.base_for("192.1.0.1") == "https://a/"
    assert b.base_for("10.0.0.1") is None


def test_resolve_caches_per_network(ncfg):
    con, rid = full_run(ncfg, FakeShodan(RUN1))
    http = FakeHttp()
    stats = contacts.resolve(ncfg, con, rid, http=http)
    ip_calls = [c for c in http.calls if "/ip/" in c]
    # notifiable (P1/P2): 192.0.2.10, .11, .21 (one /24) and 198.51.100.6 -> two RDAP queries
    assert len(ip_calls) == 2 and stats["cached"] == 2
    row = con.execute("SELECT c.abuse_email FROM services s JOIN contacts c ON c.id=s.contact_id "
                      "WHERE s.ip='192.0.2.21'").fetchone()
    assert row[0] == "abuse@example-isp.fi"


# ---------------------------------------------------------------- audit and purge

def test_audit_detects_tampering(tmp_path):
    log = tmp_path / "audit.jsonl"
    for i in range(3):
        audit.append(log, "event", n=i)
    assert audit.verify(log)[0]
    lines = log.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"n": 1', '"n": 9')
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, _, msg = audit.verify(log)
    assert not ok and "line 2" in msg
    lines = log.read_text(encoding="utf-8").splitlines()
    del lines[1]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not audit.verify(log)[0]


def test_purge_removes_old_services(ncfg):
    con, rid = pipeline(ncfg)
    con.execute("UPDATE services SET last_seen='2020-01-01T00:00:00+00:00' WHERE ip='192.0.2.21'")
    con.commit()
    assert purge.purge(ncfg, con, dry_run=True)["services"] == 1
    assert con.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 5
    purge.purge(ncfg, con)
    assert con.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 4
    assert con.execute("SELECT COUNT(*) FROM service_cves sc LEFT JOIN services s ON s.id=sc.service_id "
                       "WHERE s.id IS NULL").fetchone()[0] == 0


# ---------------------------------------------------------------- CLI

def test_cli_status_and_audit(ncfg, capsys):
    pipeline(ncfg)
    cfgfile = str(ncfg.base / "config.yaml")
    assert cli.main(["-c", cfgfile, "status"]) == 0
    assert "Latest run" in capsys.readouterr().out
    assert cli.main(["-c", cfgfile, "audit"]) == 0


def test_cli_init_writes_templates(tmp_path):
    assert cli.main(["init", str(tmp_path)]) == 0
    assert (tmp_path / "config.yaml").exists() and (tmp_path / "rules.yaml").exists()
