"""Decoy assessment: hosting labels, clone detection, emulator mix, simulators, demotion, display."""
from __future__ import annotations

import csv

from helpers import FakeShodan, banner, full_run

from scadawatch import decoys, report, score, vmap

S7_TEMPLATE = ("Copyright: Original Siemens Equipment\nPLC name: SIMATIC 300\nModule type: CPU 315-2 PN/DP\n"
               "Module: 6ES7 315-2EH14-0AB0  v.0.3\nBasic Firmware: v.3.2.6\n"
               "Serial number of module: S C-HONEY0001\nBasic Hardware: 6ES7 315-2EH14-0AB0  v.0.3\n")


def s7(ip, asn, org, serial="S C-HONEY0001", cloud=None):
    b = banner(ip, 102, "s7", asn=asn, org=org)
    b["data"] = S7_TEMPLATE.replace("S C-HONEY0001", serial)
    if cloud:
        b["cloud"] = {"provider": cloud, "region": "eu"}
    return b


def mb(ip, asn, org, device="Schneider Electric BMX P34 2020 V2.60", vulns=None):
    b = banner(ip, 502, "modbus", asn=asn, org=org, vulns=vulns)
    b["data"] = f"Unit ID: 0\n-- Device Identification: {device}\n"
    return b


KEV = {"CVE-2021-22779": {"cvss": 9.8}}   # in the fixture KEV feed -> P1 before any demotion


def scenario():
    return [
        # the screenshot pattern: Modbus + S7 on rented servers, same S7 banner (same serial) on both
        mb("203.0.113.10", "AS24940", "Hetzner Online GmbH", vulns=KEV),
        s7("203.0.113.10", "AS24940", "Hetzner Online GmbH"),
        mb("203.0.113.20", "AS202053", "UpCloud", vulns=KEV), s7("203.0.113.20", "AS202053", "UpCloud"),
        # real-looking S7 on an ISP, its own serial
        s7("198.51.100.30", "AS16086", "DNA Oyj", serial="S C-REAL00042"),
        # single Modbus on a data-centre address: label only
        mb("203.0.113.40", "AS24940", "Hetzner Online GmbH", vulns=KEV),
        # Shodan's cloud field, unknown ASN
        s7("203.0.113.50", "AS64999", "Some Cloud", serial="S C-OTHER0007", cloud="Amazon"),
        # two real M340s with identical Modbus banners: Modbus has no serial, so not a clone
        mb("198.51.100.60", "AS1759", "Telia Finland Oyj"), mb("198.51.100.61", "AS719", "Elisa Oyj"),
        # a software Modbus server
        mb("198.51.100.70", "AS1759", "Telia Finland Oyj", device="Pymodbus PM 3.12.1"),
    ]


def run(cfg, demote=True):
    con, rid = full_run(cfg, FakeShodan({"tag:ics": scenario()}))
    decoys.assess(cfg, con, rid)
    score.score_run(con, cfg.rules, rid, demote)
    hosts = {}
    for r in con.execute("SELECT ip, hosting, decoy, priority, reasons FROM services WHERE last_run_id=?", (rid,)):
        hosts.setdefault(r["ip"], []).append(r)
    return con, rid, hosts


def test_clone_plus_mix_is_a_decoy_and_demoted(cfg):
    _, _, hosts = run(cfg)
    for ip in ("203.0.113.10", "203.0.113.20"):
        svc = hosts[ip]
        assert all(s["priority"] == "P3" for s in svc)
        decoy = svc[0]["decoy"]
        assert "same Siemens S7 serial number on 2 hosts" in decoy
        assert "Modbus + Siemens S7 on one data-centre server" in decoy
        modbus = next(s for s in svc if "CVE-2021-22779" in (s["reasons"] or ""))
        assert "would otherwise be P1" in modbus["reasons"]


def test_hosting_alone_is_only_a_label(cfg):
    _, _, hosts = run(cfg)
    [svc] = hosts["203.0.113.40"]
    assert svc["hosting"] == "Hetzner" and svc["decoy"] is None and svc["priority"] == "P1"
    [aws] = hosts["203.0.113.50"]
    assert aws["hosting"] == "Amazon" and aws["decoy"] is None


def test_real_devices_are_not_flagged(cfg):
    _, _, hosts = run(cfg)
    for ip in ("198.51.100.30", "198.51.100.60", "198.51.100.61"):
        assert hosts[ip][0]["decoy"] is None and hosts[ip][0]["hosting"] is None


def test_simulator_is_a_decoy(cfg):
    _, _, hosts = run(cfg)
    assert "software server or honeypot framework" in hosts["198.51.100.70"][0]["decoy"]


def test_demotion_can_be_disabled(cfg):
    _, _, hosts = run(cfg, demote=False)
    svc = hosts["203.0.113.10"]
    assert svc[0]["decoy"] and any(s["priority"] == "P1" for s in svc)


def test_run_records_decoy_count(cfg):
    con, rid, _ = run(cfg)
    assert con.execute("SELECT decoys FROM runs WHERE id=?", (rid,)).fetchone()[0] == 3


def test_map_and_report_show_signals(cfg):
    con, rid, _ = run(cfg)
    out = vmap.write(cfg, con, rid)
    index = (out / "index.html").read_text(encoding="utf-8")
    assert "likely decoy" in index and "data-d='decoy'" in index and "data-d='hosted'" in index
    assert "Excluding likely decoys" in index
    page = (out / "hosts" / "203.0.113.10.html").read_text(encoding="utf-8")
    assert "Likely honeypot, lab or research sensor." in page
    hosted = (out / "hosts" / "203.0.113.40.html").read_text(encoding="utf-8")
    assert "Data-centre address (Hetzner)" in hosted
    csv_path, md = report.write(con, rid, cfg.out_dir, only_actionable=False)
    rows = {r["ip"]: r for r in csv.DictReader(csv_path.open(encoding="utf-8-sig"))}
    assert rows["203.0.113.40"]["hosting"] == "Hetzner" and rows["203.0.113.10"]["likely_decoy"]
    assert "Likely honeypots or sensors (scored P3): 3 hosts" in md.read_text(encoding="utf-8")


def test_hosting_by_organisation_name_and_regional_asn(cfg):
    hosts = [
        s7("203.0.113.80", "AS64900", "Servers.com, Inc.", serial="S C-A1"),        # name match
        s7("203.0.113.81", "AS198610", "Beget LLC", serial="S C-A2"),               # regional ASN list
        s7("198.51.100.82", "AS12389", "Network for PPPoE clients terminations", serial="S C-A3"),
        s7("198.51.100.83", "AS1759", "Telia Finland Oyj", serial="S C-A4"),
    ]
    con, rid = full_run(cfg, FakeShodan({"tag:ics": hosts}))
    decoys.assess(cfg, con, rid)
    got = dict(con.execute("SELECT ip, hosting FROM services"))
    assert got["203.0.113.80"] == "Servers.com, Inc." and got["203.0.113.81"] == "Beget"
    assert got["198.51.100.82"] is None and got["198.51.100.83"] is None


def test_profile_clone_with_randomised_serials(cfg):
    """A honeypot template deployed three times with different serials is still caught."""
    hosts = []
    for i, (asn, org) in enumerate([("AS198610", "Beget LLC"), ("AS200019", "ALEXHOST SRL"),
                                    ("AS64901", "Example Telecom")]):
        ip = f"192.0.2.{90 + i}"
        hosts += [mb(ip, asn, org), s7(ip, asn, org, serial=f"S C-RAND{i}")]
    # a fourth host with the same models but different firmware is not part of the template
    hosts += [mb("192.0.2.99", "AS64902", "Other Telecom", device="Schneider Electric BMX P34 2020 V3.40"),
              s7("192.0.2.99", "AS64902", "Other Telecom", serial="S C-OTHER")]
    con, rid = full_run(cfg, FakeShodan({"tag:ics": hosts}))
    decoys.assess(cfg, con, rid)
    verdict = dict(con.execute("SELECT DISTINCT ip, decoy FROM services"))
    for i in range(3):
        assert "identical multi-protocol device profile on 3 hosts" in verdict[f"192.0.2.{90 + i}"]
    assert verdict["192.0.2.99"] is None


def test_reparse_applies_new_rules_without_credits(cfg, monkeypatch):
    from scadawatch import cli, collect
    client = FakeShodan({"port:102": [s7("203.0.113.70", "AS64903", "Example Hosting Oy", serial="S C-R1")]})
    monkeypatch.setattr(collect, "get_client", lambda c: client)
    cfgfile = str(cfg.base / "config.yaml")
    assert cli.main(["-c", cfgfile, "collect", "--query", "s7"]) == 0
    con = cfg_db(cfg)
    con.execute("UPDATE services SET serial_hash=NULL, device_order=NULL")   # as collected by an older version
    con.commit()
    searched = len(client.searched)
    assert cli.main(["-c", cfgfile, "reparse"]) == 0
    row = con.execute("SELECT serial_hash, device_order FROM services").fetchone()
    assert row["serial_hash"] and row["device_order"] == "6ES7 315-2EH14-0AB0"
    assert len(client.searched) == searched                                    # no Shodan queries


def cfg_db(cfg):
    from scadawatch import db
    return db.connect(cfg.db_path)
