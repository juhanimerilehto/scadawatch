"""Offline end-to-end tests of the v0.1 pipeline."""
from __future__ import annotations

import csv

import pytest
from helpers import RUN1, FakeShodan, by_ip, full_run, write_feeds

from scadawatch import cli, collect, db, report
from scadawatch.config import ConfigError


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
