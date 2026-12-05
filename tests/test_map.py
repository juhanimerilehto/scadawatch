"""Exploit enrichment, GitHub PoC index, CWE/CAPEC catalogue, threat mapping and the vulnerability map."""
from __future__ import annotations

import json

from helpers import RUN1, FakeShodan, banner, full_run

from scadawatch import cli, db, pocs, threats, vmap
from scadawatch.cwe import Catalog


class FakePoc:
    def __init__(self, data):
        self.data = data
        self.calls = []

    def get(self, cve):
        self.calls.append(cve)
        return self.data.get(cve, [])


def poc_entries(n):
    return [{"full_name": f"user{i}/poc-{i}", "html_url": f"https://github.com/user{i}/poc-{i}",
             "description": f"PoC {i}", "created_at": f"2024-01-0{i % 9 + 1}T00:00:00Z",
             "stargazers_count": i} for i in range(n)]


# ---------------------------------------------------------------- exploits

def test_feed_exploits_are_stored_with_details(cfg):
    con, _ = full_run(cfg, FakeShodan(RUN1))
    rows = {r["source"]: r for r in con.execute("SELECT * FROM exploits WHERE cve='CVE-2019-10929'")}
    assert rows["exploitdb"]["url"] == "https://www.exploit-db.com/exploits/47001"
    assert rows["exploitdb"]["verified"] == 1 and rows["exploitdb"]["kind"] == "dos"
    assert rows["metasploit"]["ref"] == "auxiliary/scanner/scada/s7_dos"
    assert rows["metasploit"]["rank"] == "normal"
    assert rows["metasploit"]["url"].endswith("/modules/auxiliary/scanner/scada/s7_dos.rb")
    kev = con.execute("SELECT kev, kev_name FROM cve_intel WHERE cve='CVE-2021-22779'").fetchone()
    assert kev["kev"] == 1


def test_poc_index_keeps_top_and_total_and_caches(cfg):
    con, rid = full_run(cfg, FakeShodan(RUN1))
    client = FakePoc({"CVE-2019-10929": poc_entries(15)})
    assert pocs.enrich(cfg, con, rid, client=client) == 4          # every CVE of the run looked up once
    rows = con.execute("SELECT stars FROM exploits WHERE cve='CVE-2019-10929' AND source='github' "
                       "ORDER BY stars DESC").fetchall()
    assert [r[0] for r in rows] == list(range(14, 4, -1))          # top 10 by stars
    assert con.execute("SELECT total FROM poc_fetch WHERE cve='CVE-2019-10929'").fetchone()[0] == 15
    assert con.execute("SELECT total FROM poc_fetch WHERE cve='CVE-2022-0001'").fetchone()[0] == 0
    client2 = FakePoc({})
    assert pocs.enrich(cfg, con, rid, client=client2) == 0 and client2.calls == []


# ---------------------------------------------------------------- catalogue and threats

def test_catalog_falls_back_to_parent_patterns():
    cat = Catalog(
        {"CWE-1": {"name": "Child", "capec": [], "parent": "CWE-2"},
         "CWE-2": {"name": "Parent", "capec": ["CAPEC-9"], "parent": None}},
        {"CAPEC-9": {"name": "Pattern", "likelihood": "High", "severity": "High"}},
    )
    assert cat.name("CWE-1") == "Child"
    [p] = cat.attack_patterns("CWE-1")
    assert p["id"] == "CAPEC-9" and p["via"] == "CWE-2" and p["likelihood"] == "High"
    assert cat.attack_patterns("CWE-404") == []


def test_vector_decoding():
    v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert threats.vector_summary(v) == "network, low complexity, no privileges, no user interaction"
    assert ("Attack vector", "Network") in threats.describe_vector(v)
    assert threats.vector_summary("AV:N/AC:L/Au:N/C:P/I:P/A:P").startswith("network, low complexity, no privileges")
    assert threats.describe_vector(None) == []


def test_threat_mapping(cfg):
    svc = [
        {"protocol": "Siemens S7", "port": 102, "unauthenticated": True, "cves": [
            {"cve": "CVE-X", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "cwes": ["CWE-798"],
             "kev": False, "exploit_count": 2}]},
    ]
    ids = {t["id"]: t for t in threats.map_threats(cfg.rules, svc)}
    for tid in ("T0883", "T0855", "T0843", "T0858", "T0812", "T0819", "T0866", "T0814"):
        assert tid in ids, tid
    assert any("CVE-X has a public exploit" in x for x in ids["T0866"]["evidence"])
    fox = [{"protocol": "Niagara Fox", "port": 1911, "unauthenticated": False, "cves": []}]
    ids = {t["id"] for t in threats.map_threats(cfg.rules, fox)}
    assert "T0883" in ids and "T0855" not in ids and "T0866" not in ids


# ---------------------------------------------------------------- map

def _nvd(con, cve, vector, cwes="CWE-306", advisories="https://vendor.example/adv"):
    con.execute("INSERT INTO cve_nvd (cve, cvss, cvss_version, severity, vector, cwes, description, advisories, "
                "published, status, fetched) VALUES (?, 9.8, '3.1', 'CRITICAL', ?, ?, 'desc', ?, '2024-01-01', "
                "'found', '2026-01-01')", (cve, vector, cwes, advisories))
    con.commit()


def test_build_host_map(cfg):
    con, rid = full_run(cfg, FakeShodan(RUN1))
    _nvd(con, "CVE-2019-10929", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
    pocs.enrich(cfg, con, rid, client=FakePoc({"CVE-2019-10929": poc_entries(3)}))
    cat = Catalog({"CWE-306": {"name": "Missing Authentication", "capec": ["CAPEC-12"], "parent": None}},
                  {"CAPEC-12": {"name": "Choosing Message Identifier", "likelihood": "High", "severity": "High"}})
    hosts = {h["ip"]: h for h in vmap.build(cfg, con, rid, catalog=cat)}
    assert len(hosts) == 5 and list(hosts)[0] in ("192.0.2.10", "192.0.2.11")   # P1 hosts first
    s7 = hosts["192.0.2.11"]
    assert s7["priority"] == "P1" and s7["summary"]["exploits"] == 2 and s7["summary"]["pocs"] == 3
    cve = s7["services"][0]["cves"][0]
    assert cve["vector_summary"].startswith("network") and cve["cwes"][0]["name"] == "Missing Authentication"
    assert {e["ref"] for e in cve["exploits"]["metasploit"]} == {"auxiliary/scanner/scada/s7_dos"}
    assert cve["exploits"]["github_total"] == 3 and cve["attack_patterns"][0]["id"] == "CAPEC-12"
    assert "Clients can read and write memory" in s7["services"][0]["protocol_notes"]
    tids = {t["id"] for t in s7["threats"]}
    assert {"T0883", "T0855", "T0866", "T0814", "T0843"} <= tids
    assert s7["attack_patterns"][0]["cves"] == ["CVE-2019-10929"]


def test_map_files_and_escaping(cfg):
    evil = banner("192.0.2.66", 502, "modbus", '<script>alert(1)</script>', '"><img src=x onerror=alert(2)>',
                  org="Evil <b>Org</b>")
    evil["hostnames"] = ["<svg onload=alert(3)>.example"]
    v6 = banner("2001:db8::5", 47808, "bacnet", "BACnet")
    con, rid = full_run(cfg, FakeShodan({"tag:ics": RUN1["tag:ics"] + [evil, v6]}))
    _nvd(con, "CVE-2021-22779", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
         advisories="javascript:alert(4)\nhttps://vendor.example/ok")
    out = vmap.write(cfg, con, rid)
    files = {p.name for p in (out / "hosts").iterdir()}
    assert "192.0.2.66.html" in files and "2001_db8__5.html" in files and (out / "index.html").exists()
    data = json.loads((out / "map.json").read_text(encoding="utf-8"))
    assert len(data["hosts"]) == 6 and data["meta"]["run_id"] == rid
    for page in [out / "index.html", *(out / "hosts").glob("*.html")]:
        text = page.read_text(encoding="utf-8")
        assert "<script>alert" not in text and "<img src=x" not in text and "<svg onload" not in text
        assert "<b>Org</b>" not in text and 'href="javascript:' not in text
    host = (out / "hosts" / "192.0.2.66.html").read_text(encoding="utf-8")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in host and "Content-Security-Policy" in host
    s7page = (out / "hosts" / "192.0.2.10.html").read_text(encoding="utf-8")
    assert 'href="https://vendor.example/ok"' in s7page and "javascript:alert(4)" in s7page   # shown as text only
    audit_log = cfg.audit_path.read_text(encoding="utf-8")
    assert '"event": "map"' in audit_log


def test_cli_map_single_host(cfg, capsys):
    full_run(cfg, FakeShodan(RUN1))
    assert cli.main(["-c", str(cfg.base / "config.yaml"), "map", "--ip", "192.0.2.11"]) == 0
    out = capsys.readouterr().out.strip().splitlines()[-1]
    assert out.endswith("192.0.2.11.html")
    con = db.connect(cfg.db_path)
    assert con.execute("SELECT COUNT(*) FROM exploits").fetchone()[0] == 2
