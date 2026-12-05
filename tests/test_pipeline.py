"""Offline end-to-end tests: fake Shodan client, sample feeds, documentation-range IPs."""
from __future__ import annotations

import csv
import gzip
import json
import shutil
from importlib import resources
from pathlib import Path

import pytest

from scadawatch import cli, collect, db, feeds, report, score
from scadawatch.config import ConfigError, load_config


def banner(ip, port, module, product=None, version=None, vulns=None, asn="AS64500", org="Example Utility Oy"):
    return {
        "ip_str": ip, "port": port, "transport": "tcp", "product": product, "version": version,
        "org": org, "isp": "Example ISP", "asn": asn, "hostnames": [],
        "location": {"country_code": "FI", "city": "Oulu"},
        "timestamp": "2026-12-01T10:00:00", "_shodan": {"module": module},
        "vulns": vulns or {},
    }


class FakeShodan:
    def __init__(self, results: dict[str, list[dict]], credits=100):
        self.results = results
        self.credits = credits
        self.searched = []

    def _match(self, query):
        return self.results.get(query.split(" ")[0], [])

    def count(self, query, facets=None):
        return {"total": len(self._match(query))}

    def info(self):
        return {"query_credits": self.credits}

    def search_cursor(self, query, minify=True, retries=5, fields=None):
        self.searched.append(query)
        yield from self._match(query)


RUN1 = {
    "tag:ics": [
        banner("192.0.2.10", 502, "modbus", "Schneider Electric BMX", "v2.1",
               {"CVE-2021-22779": {"cvss": 9.8}}),                       # KEV -> P1
        banner("192.0.2.11", 102, "s7", "Siemens S7-300",
               vulns={"CVE-2019-10929": {"cvss": 5.9}}),                  # exploit + unauth -> P1
        banner("198.51.100.5", 1911, "fox", "Niagara 4", "4.9",
               {"CVE-2022-0001": {"cvss": 6.5}}, asn="AS64501", org="Kiinteistö Oy"),  # P3
        banner("198.51.100.6", 4840, "opc-ua", "OPC UA Server", asn="AS64501", org="Kiinteistö Oy",
               vulns={"CVE-2023-0002": {"cvss": 7.5}}),                   # EPSS 0.2 -> P2
    ],
    "port:502": [
        banner("192.0.2.10", 502, "modbus", "Schneider Electric BMX", "v2.1",
               {"CVE-2021-22779": {"cvss": 9.8}}),                        # duplicate across queries
        banner("192.0.2.20", 502, "https", "nginx"),                       # not ICS, module says https
        banner("192.0.2.21", 502, None),                                   # port fallback -> Modbus, low
    ],
}


def write_feeds(d: Path, epss_high="0.05"):
    d.mkdir(parents=True, exist_ok=True)
    (d / "kev.json").write_text(json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2021-22779", "dateAdded": "2024-01-15", "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "CVE-2099-9999", "dateAdded": "2025-01-01", "knownRansomwareCampaignUse": "Known"},
    ]}), encoding="utf-8")
    with gzip.open(d / "epss.csv.gz", "wt", encoding="utf-8") as fh:
        fh.write("#model_version:v2025.03.14,score_date:2026-12-04T00:00:00Z\n")
        fh.write("cve,epss,percentile\n")
        fh.write("CVE-2021-22779,0.61,0.98\nCVE-2019-10929,0.01,0.40\n")
        fh.write(f"CVE-2022-0001,{epss_high},0.50\nCVE-2023-0002,0.20,0.95\n")
    with (d / "exploitdb.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "file", "description", "codes"])
        w.writerow(["1", "x", "S7 DoS", "CVE-2019-10929;OSVDB-1"])
    (d / "metasploit.json").write_text(json.dumps({
        "auxiliary/scanner/x": {"references": ["CVE-2019-10929", "URL-https://example.org"]},
    }), encoding="utf-8")


@pytest.fixture
def cfg(tmp_path):
    for name in ("config.yaml", "rules.yaml"):
        with resources.as_file(resources.files("scadawatch") / "templates" / name) as src:
            shutil.copyfile(src, tmp_path / name)
    c = load_config(tmp_path / "config.yaml")
    c.queries = [{"name": "ics-tag", "query": "tag:ics"}, {"name": "modbus", "query": "port:502"}]
    write_feeds(c.feeds_dir)
    return c


def full_run(cfg, client):
    con = db.connect(cfg.db_path)
    rid = collect.collect(cfg, con, client)
    wanted = {r["cve"] for r in con.execute("SELECT DISTINCT cve FROM service_cves")}
    feeds.enrich(con, feeds.load(cfg, wanted))
    score.score_run(con, cfg.rules, rid)
    return con, rid


def by_ip(con, run_id):
    return {(r["ip"], r["port"]): r for r in con.execute("SELECT * FROM services WHERE last_run_id=?", (run_id,))}


def test_classification_and_priorities(cfg):
    con, rid = full_run(cfg, FakeShodan(RUN1))
    s = by_ip(con, rid)
    assert ("192.0.2.20", 502) not in s, "web server on 502 must be dropped"
    assert s[("192.0.2.21", 502)]["confidence"] == "low"
    assert s[("192.0.2.10", 502)]["priority"] == "P1" and "KEV" in s[("192.0.2.10", 502)]["reasons"]
    assert s[("192.0.2.11", 102)]["priority"] == "P1" and "exploit" in s[("192.0.2.11", 102)]["reasons"]
    assert s[("198.51.100.6", 4840)]["priority"] == "P2"
    assert s[("198.51.100.5", 1911)]["priority"] == "P3"
    assert s[("192.0.2.21", 502)]["priority"] == "P2"  # unauthenticated Modbus, no CVE
    assert len(s) == 5 and all(r["status"] == "new" for r in s.values())


def test_second_run_tracks_changes(cfg):
    full_run(cfg, FakeShodan(RUN1))
    run2 = {k: [dict(b) for b in v] for k, v in RUN1.items()}
    run2["tag:ics"][2]["version"] = "4.10"                      # Niagara upgraded -> changed
    run2["tag:ics"] = [b for b in run2["tag:ics"] if b["ip_str"] != "198.51.100.6"]  # OPC UA gone
    write_feeds(cfg.feeds_dir, epss_high="0.50")                   # P2 by EPSS now
    con, rid = full_run(cfg, FakeShodan(run2))
    s = by_ip(con, rid)
    assert s[("198.51.100.5", 1911)]["status"] == "changed"
    assert s[("198.51.100.5", 1911)]["priority"] == "P2"
    assert s[("192.0.2.10", 502)]["status"] == "unchanged"
    assert ("198.51.100.6", 4840) not in s

    csv_path, md_path = report.write(con, rid, cfg.out_dir)
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8-sig")))
    assert [r["ip"] for r in rows] == ["198.51.100.5"]       # only actionable rows
    md = md_path.read_text(encoding="utf-8")
    assert "possibly fixed): 1" in md and "CVE-2021-22779" in md


def test_escalation_without_banner_change(cfg):
    full_run(cfg, FakeShodan(RUN1))
    write_feeds(cfg.feeds_dir, epss_high="0.50")
    con, rid = full_run(cfg, FakeShodan(RUN1))
    assert by_ip(con, rid)[("198.51.100.5", 1911)]["status"] == "escalated"


def test_budget_guard(cfg):
    cfg.shodan["max_query_credits"] = 0
    with pytest.raises(collect.BudgetError):
        collect.collect(cfg, db.connect(cfg.db_path), FakeShodan(RUN1))
    cfg.shodan["max_query_credits"] = 50
    with pytest.raises(collect.BudgetError):
        collect.collect(cfg, db.connect(cfg.db_path), FakeShodan(RUN1, credits=0))


def test_scope_required(cfg):
    cfg.shodan["scope"] = ""
    with pytest.raises(ConfigError):
        cfg.full_query("port:502")
    cfg.shodan["allow_global"] = True
    assert cfg.full_query("port:502") == "port:502"


def test_queries_carry_scope(cfg):
    client = FakeShodan(RUN1)
    full_run(cfg, client)
    assert all(q.endswith("country:FI") for q in client.searched)


def test_missing_feeds_do_not_crash(cfg):
    for f in cfg.feeds_dir.iterdir():
        f.unlink()
    con, rid = full_run(cfg, FakeShodan(RUN1))
    assert by_ip(con, rid)[("192.0.2.10", 502)]["priority"] == "P2"  # CVSS 9.8 still counts


def test_cli_init_and_report(tmp_path, cfg):
    assert cli.main(["init", str(tmp_path / "new")]) == 0
    assert (tmp_path / "new" / "config.yaml").exists()
    full_run(cfg, FakeShodan(RUN1))
    assert cli.main(["-c", str(cfg.base / "config.yaml"), "report", "--all"]) == 0
    assert list(cfg.out_dir.glob("*_all.csv"))


def test_cli_scope_override(cfg, monkeypatch):
    client = FakeShodan(RUN1)
    monkeypatch.setattr(collect, "get_client", lambda c: client)
    assert cli.main(["-c", str(cfg.base / "config.yaml"), "estimate", "--scope", "asn:AS64500"]) == 0
    assert cli.main(["-c", str(cfg.base / "config.yaml"), "collect", "--scope", "asn:AS64500"]) == 0
    assert client.searched and all(q.endswith("asn:AS64500") for q in client.searched)
    con = db.connect(cfg.db_path)
    assert con.execute("SELECT scope FROM runs ORDER BY id DESC").fetchone()["scope"] == "asn:AS64500"
