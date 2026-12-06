"""Banner identity parsing, IT-service guard, NVD CPE version matching, query resilience (v0.3)."""
from __future__ import annotations

import pytest
from helpers import RUN1, FakeShodan, banner, full_run

from scadawatch import cli, cpematch, db, score, vmap
from scadawatch.config import load_rules
from scadawatch.identity import identify, is_it_service, parse_modbus, parse_s7

S7_300 = ("Copyright: Original Siemens Equipment\nPLC name: SIMATIC 300(4)\nModule type: CPU 315-2 PN/DP\n"
          "Module: 6ES7 315-2EH14-0AB0  v.0.3\nBasic Firmware: 6ES7 315-2EH14-0AB0  v.3.2.0\n"
          "Module name: CPU 315-2 PN/DP\nSerial number of module: S C-X0000000\nPlant identification: \n"
          "Basic Hardware: 6ES7 315-2EH14-0AB0  v.0.3\n")
S7_1200 = ("Module: 6ES7 214-1HG40-0XB0  v.0.9\nBasic Firmware: 6ES7 214-1HG40-0XB0  v.4.2.2\n"
           "Basic Hardware: 6ES7 214-1HG40-0XB0  v.0.9\n")


def modbus_data(device_id: str) -> str:
    return f"Unit ID: 0\n-- Slave ID Data: Illegal Function (Error)\n-- Device Identification: {device_id}\n"


@pytest.fixture
def rules(cfg):
    return cfg.rules


# ---------------------------------------------------------------- parsing

def test_parse_s7_300(rules):
    ident = identify({"data": S7_300}, "Siemens S7", rules)
    assert ident.order == "6ES7 315-2EH14-0AB0" and ident.firmware == "3.2.0"
    assert ident.model == "CPU 315-2 PN/DP" and ident.name == "Siemens SIMATIC S7-300"
    assert "cpe:2.3:o:siemens:simatic_s7-300_cpu_315-2_pn\\/dp_firmware" in ident.cpes


def test_parse_s7_1200_and_f_cpu(rules):
    ident = identify({"data": S7_1200}, "Siemens S7", rules)
    assert ident.firmware == "4.2.2" and ident.name == "Siemens SIMATIC S7-1200"
    assert ident.cpes == ["cpe:2.3:o:siemens:simatic_s7-1200_cpu_firmware",
                          "cpe:2.3:o:siemens:simatic_s7-1200_cpu_1214c_firmware"]
    f_cpu = identify({"data": S7_1200.replace("1HG40", "1AF40")}, "Siemens S7", rules)
    assert "cpe:2.3:o:siemens:simatic_s7-1200_cpu_1214fc_firmware" in f_cpu.cpes


def test_s7_without_identity_is_not_identified():
    assert parse_s7("").vendor == ""
    assert parse_s7("\x03\x00\x00\x16 binary only").vendor == ""


def test_parse_s7_firmware_without_order_on_line():
    ident = parse_s7("Module: 6ES7 315-2EH14-0AB0  v.0.3\nBasic Firmware: v.3.2.6\nModule type: CPU 315-2 PN/DP\n")
    assert ident.firmware == "3.2.6" and ident.order == "6ES7 315-2EH14-0AB0"


@pytest.mark.parametrize("device_id, vendor, model, firmware, rule", [
    ("Schneider Electric BMX P34 2020 V2.60", "Schneider Electric", "BMX P34 2020", "2.60",
     "Schneider Electric Modicon M340 CPU"),
    ("Schneider Electric BMX NOE 0100 V2.90", "Schneider Electric", "BMX NOE 0100", "2.90",
     "Schneider Electric Modicon M340 communication module"),
    ("Phoenix Contact EV-SEC 1.9.1-release+488139.20260806.3d5989ebe", "Phoenix Contact", "EV-SEC", "1.9.1",
     "Phoenix Contact CHARX SEC-3xxx charge controller"),
    ("Danfoss AK-SM 800A G08.053", "Danfoss", "AK-SM 800A", "08.053", "Danfoss AK-SM 800A system manager"),
    ("ABB ABB 3.0.2", "ABB", "", "3.0.2", ""),
    ("AB Regin", "AB Regin", "", "", ""),
    ("Phoenix Contact GmbH & Co. KG 2907983 1.5.0", "Phoenix Contact GmbH & Co. KG", "2907983", "1.5.0", ""),
])
def test_parse_modbus_device_identification(rules, device_id, vendor, model, firmware, rule):
    ident = identify({"data": modbus_data(device_id)}, "Modbus", rules)
    assert (ident.vendor, ident.model, ident.firmware, ident.name) == (vendor, model, firmware, rule)


def test_modbus_rules_produce_cpes(rules):
    m340 = identify({"data": modbus_data("Schneider Electric BMX P34 2020 V2.60")}, "Modbus", rules)
    assert "cpe:2.3:o:schneider-electric:modicon_m340_bmxp342020_firmware" in m340.cpes
    assert "cpe:2.3:o:schneider-electric:modicon_m340_bmx_p34-2020_firmware" in m340.cpes
    noe = identify({"data": modbus_data("Schneider Electric BMX NOE 0100 V2.90")}, "Modbus", rules)
    assert "cpe:2.3:o:schneider-electric:modicon_m340_bmx_noe_0100_firmware" in noe.cpes
    charx = identify({"data": modbus_data("Phoenix Contact EV-SEC 1.6.3-release+4975")}, "Modbus", rules)
    assert len(charx.cpes) == 4 and charx.note
    danfoss = identify({"data": modbus_data("Danfoss AK-SM 800A G08.053")}, "Modbus", rules)
    assert danfoss.compare_versions is False


def test_modbus_errors_and_simulators(rules):
    assert parse_modbus(modbus_data("Illegal Function (Error)")).vendor == ""
    sim = identify({"data": modbus_data("Pymodbus PM 3.12.1")}, "Modbus", rules)
    assert sim.simulator and sim.firmware == "3.12.1" and not sim.cpes


def test_it_service_guard():
    assert is_it_service({"data": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n"})
    assert is_it_service({"data": "HTTP/1.1 200 OK\r\nServer: nginx"})
    assert is_it_service({"data": "", "product": "OpenSSH"})
    assert is_it_service({"data": "x", "cpe23": ["cpe:2.3:a:apache:http_server:2.4.58"]})
    assert not is_it_service({"data": S7_300})
    assert not is_it_service({"data": modbus_data("Schneider Electric BMX P34 2020 V2.60")})


# ---------------------------------------------------------------- version matching

def test_version_keys():
    assert cpematch.vkey("4.2.2") < cpematch.vkey("4.4.0") < cpematch.vkey("4.10")
    assert cpematch.vkey("2.60") > cpematch.vkey("2.39")


@pytest.mark.parametrize("criteria, fw, expected", [
    ([{"version": "*", "end_excl": "4.4.0"}], "4.2.2", "version"),
    ([{"version": "*", "end_excl": "4.4.0"}], "4.5.1", None),
    ([{"version": "*", "start_incl": "4.0", "end_incl": "4.2.2"}], "4.2.2", "version"),
    ([{"version": "*", "start_excl": "4.2.2", "end_excl": "5"}], "4.2.2", None),
    ([{"version": "4.5.0"}], "4.5.0", "version"),
    ([{"version": "4.5.0"}], "4.5.1", None),
    ([{"version": "*"}], "1.0", "all_versions"),
    ([{"version": "-"}], "", "all_versions"),
    ([{"version": "*", "end_excl": "3.0"}], "", "product_only"),
    ([{"version": "*", "end_excl": "4.4.0"}, {"version": "*"}], "9.9", "all_versions"),
])
def test_evaluate(criteria, fw, expected):
    assert cpematch.evaluate(criteria, fw) == expected


def test_evaluate_without_version_comparison():
    assert cpematch.evaluate([{"version": "*", "end_excl": "4.0"}], "08.053", compare=False) == "product_only"


def nvd_cve(cve_id, criteria, score=9.8, cwe="CWE-306"):
    return {
        "id": cve_id, "published": "2024-01-01T00:00:00",
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": cwe}]}],
        "descriptions": [{"lang": "en", "value": f"{cve_id} test"}], "references": [],
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": criteria}]}],
    }


def crit(product, version="*", **bounds):
    m = {"vulnerable": True, "criteria": f"{product}:{version}:*:*:*:*:*:*:*"}
    names = {"end_excl": "versionEndExcluding", "end_incl": "versionEndIncluding",
             "start_incl": "versionStartIncluding"}
    m.update({names[k]: v for k, v in bounds.items()})
    return m


def test_extract_handles_escaped_slash():
    p = "cpe:2.3:o:siemens:simatic_s7-300_cpu_315-2_pn\\/dp_firmware"
    cve = nvd_cve("CVE-1", [crit(p, end_excl="3.2.8"), crit("cpe:2.3:o:x:other_firmware")])
    assert cpematch.extract(cve, p) == [
        {"version": "*", "start_incl": None, "start_excl": None, "end_incl": None, "end_excl": "3.2.8"}]


class FakeProductNvd:
    """Stands in for NvdClient: answers virtualMatchString queries from a dict."""

    url = "https://nvd.example/cves"
    interval = 0.0

    def __init__(self, by_product):
        self.by_product = by_product
        self.calls = []
        test = self

        class Http:
            def get(self, url, params=None):
                test.calls.append(params["virtualMatchString"])
                vulns = [{"cve": c} for c in test.by_product.get(params["virtualMatchString"], [])]

                class R:
                    status_code = 200

                    def json(self):
                        return {"vulnerabilities": vulns, "resultsPerPage": len(vulns), "totalResults": len(vulns)}

                    def raise_for_status(self):
                        pass
                return R()

        self.http = Http()

    def _wait(self):
        pass


def test_match_run_infers_cves_from_banners(cfg):
    fam = "cpe:2.3:o:siemens:simatic_s7-1200_cpu_firmware"
    model = "cpe:2.3:o:siemens:simatic_s7-1200_cpu_1214c_firmware"
    m340 = "cpe:2.3:o:schneider-electric:modicon_m340_firmware"
    client = FakeProductNvd({
        fam: [nvd_cve("CVE-2019-10936", [crit(fam, end_excl="4.4.0")]),
              nvd_cve("CVE-2021-37172", [crit(fam, "4.5.0")])],
        model: [nvd_cve("CVE-2020-0001", [crit(model)], score=5.0)],
        m340: [nvd_cve("CVE-2021-22779", [crit(m340, end_incl="3.30")])],
    })
    s7 = banner("192.0.2.30", 102, "s7")
    s7["data"] = S7_1200
    mb = banner("192.0.2.31", 502, "modbus")
    mb["data"] = modbus_data("Schneider Electric BMX P34 2020 V2.60")
    dan = banner("192.0.2.32", 502, "modbus")
    dan["data"] = modbus_data("Danfoss AK-SM 800A G08.053")
    con, rid = full_run(cfg, FakeShodan({"tag:ics": [s7, mb, dan]}))
    stats = cpematch.match_run(cfg, con, rid, client=client)
    links = {(r["ip"], r["cve"]): r["match"] for r in con.execute(
        "SELECT s.ip, sc.cve, sc.match FROM service_cves sc JOIN services s ON s.id = sc.service_id "
        "WHERE sc.source='banner'")}
    assert links[("192.0.2.30", "CVE-2019-10936")] == "version"        # 4.2.2 < 4.4.0
    assert ("192.0.2.30", "CVE-2021-37172") not in links                # exact 4.5.0 only
    assert links[("192.0.2.30", "CVE-2020-0001")] == "all_versions"
    assert links[("192.0.2.31", "CVE-2021-22779")] == "version"        # 2.60 <= 3.30
    assert stats["with_rule"] == 3
    # Danfoss: rule matched, but no CVEs offered for its product -> nothing linked
    assert not any(ip == "192.0.2.32" for ip, _ in links)
    # NVD cache was filled from the product fetch, and each product fetched once
    assert con.execute("SELECT cvss FROM cve_nvd WHERE cve='CVE-2019-10936'").fetchone()[0] == 9.8
    cpematch.match_run(cfg, con, rid, client=client)
    assert len(client.calls) == len(set(client.calls))


def test_product_only_is_shown_but_not_scored(cfg):
    m340 = "cpe:2.3:o:schneider-electric:modicon_m340_firmware"
    client = FakeProductNvd({m340: [nvd_cve("CVE-2099-0001", [crit(m340, end_excl="9.0")], score=9.9)]})
    mb = banner("192.0.2.40", 502, "modbus")
    mb["data"] = modbus_data("Schneider Electric BMX P34 2020")      # no firmware in the banner
    con, rid = full_run(cfg, FakeShodan({"tag:ics": [mb]}))
    cpematch.match_run(cfg, con, rid, client=client)
    score.score_run(con, cfg.rules, rid)
    row = con.execute("SELECT priority, reasons FROM services").fetchone()
    assert "CVSS" not in row["reasons"]                                 # 9.9 not counted
    [host] = vmap.build(cfg, con, rid)
    assert host["summary"]["cves"] == 0 and host["summary"]["possible_cves"] == 1
    assert host["services"][0]["cves"][0]["match"] == "product_only"


# ---------------------------------------------------------------- collection

def test_it_services_on_ics_ports_are_dropped(cfg):
    fake_mms = banner("192.0.2.50", 102, "iec-61850", "OpenSSH")
    fake_mms["data"] = "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4\r\n"
    real_mms = banner("192.0.2.51", 102, "iec-61850")
    real_mms["data"] = "MMS Server\nVendor: Example\nModel: IED\n"
    con, rid = full_run(cfg, FakeShodan({"tag:ics": [fake_mms, real_mms]}))
    ips = {r[0]: r[1] for r in con.execute("SELECT ip, protocol FROM services")}
    assert ips == {"192.0.2.51": "IEC 61850 MMS"}
    assert con.execute("SELECT non_ics FROM runs WHERE id=?", (rid,)).fetchone()[0] == 1


class FailingShodan(FakeShodan):
    def __init__(self, results, fail):
        super().__init__(results)
        self.fail = fail

    def search_cursor(self, query, minify=True, retries=5, fields=None):
        if query.split(" ")[0] in self.fail:
            raise RuntimeError('The "tag" filter is only available to Corporate API customers and higher.')
        yield from super().search_cursor(query, minify, retries, fields)


def test_failing_query_does_not_stop_the_run(cfg):
    from scadawatch import collect
    cfg.queries = [{"name": "ics-tag", "query": "tag:ics"}, {"name": "modbus", "query": "port:502"}]
    con = db.connect(cfg.db_path)
    rid = collect.collect(cfg, con, FailingShodan(RUN1, {"tag:ics"}))
    assert con.execute("SELECT finished FROM runs WHERE id=?", (rid,)).fetchone()[0]
    assert con.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 2   # the two port:502 ICS services
    with pytest.raises(RuntimeError):
        collect.collect(cfg, con, FailingShodan(RUN1, {"tag:ics", "port:502"}))


def test_cli_query_selection(cfg, capsys, monkeypatch):
    from scadawatch import collect
    client = FakeShodan(RUN1)
    monkeypatch.setattr(collect, "get_client", lambda c: client)
    path = str(cfg.base / "config.yaml")
    assert cli.main(["-c", path, "estimate", "--query", "nope"]) == 2
    assert cli.main(["-c", path, "collect", "--query", "modbus"]) == 0
    assert client.searched == ["port:502 country:FI"]


def test_old_rules_file_gets_builtin_sections(tmp_path):
    (tmp_path / "rules.yaml").write_text(
        "protocols:\n  - {name: Modbus, modules: [modbus], ports: [502], unauthenticated: true}\n"
        "priority: {}\n", encoding="utf-8")
    rules = load_rules(tmp_path / "rules.yaml")
    assert rules.identities and rules.threats and "pymodbus" in rules.simulators


def test_init_rules_refresh_keeps_backup(tmp_path):
    assert cli.main(["init", str(tmp_path)]) == 0
    (tmp_path / "rules.yaml").write_text("protocols: []\n", encoding="utf-8")
    (tmp_path / "config.yaml").write_text("# mine\n", encoding="utf-8")
    assert cli.main(["init", str(tmp_path), "--rules"]) == 0
    assert (tmp_path / "rules.yaml.bak").read_text(encoding="utf-8") == "protocols: []\n"
    assert "identities:" in (tmp_path / "rules.yaml").read_text(encoding="utf-8")
    assert (tmp_path / "config.yaml").read_text(encoding="utf-8") == "# mine\n"


def test_possible_kev_is_reported_not_scored(cfg):
    from scadawatch import feeds
    m340 = "cpe:2.3:o:schneider-electric:modicon_m340_firmware"
    client = FakeProductNvd({m340: [nvd_cve("CVE-2099-9999", [crit(m340, end_excl="9.0")])]})   # in fixture KEV
    mb = banner("192.0.2.41", 502, "modbus")
    mb["data"] = modbus_data("Schneider Electric BMX P34 2020")
    con, rid = full_run(cfg, FakeShodan({"tag:ics": [mb]}))
    cpematch.match_run(cfg, con, rid, client=client)
    feeds.enrich(con, feeds.load(cfg, {"CVE-2099-9999"}))
    score.score_run(con, cfg.rules, rid)
    row = con.execute("SELECT priority, reasons, product FROM services").fetchone()
    assert row["priority"] == "P2"                                   # not P1: version not compared
    assert "possible CISA KEV, version not compared: CVE-2099-9999" in row["reasons"]
    assert row["product"] == "Schneider Electric BMX P34 2020"
