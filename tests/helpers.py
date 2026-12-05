"""Shared test helpers: fake Shodan client, sample feeds, documentation-range IPs."""
from __future__ import annotations

import csv
import gzip
import json
from pathlib import Path

from scadawatch import collect, db, feeds, score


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
        w.writerow(["id", "file", "description", "date_published", "type", "platform", "verified", "codes"])
        w.writerow(["47001", "x", "Siemens S7 - Denial of Service", "2019-10-10", "dos", "hardware", "1",
                    "CVE-2019-10929;OSVDB-1"])
    (d / "metasploit.json").write_text(json.dumps({
        "auxiliary_scanner_scada_s7_dos": {
            "name": "Siemens S7 Denial of Service", "fullname": "auxiliary/scanner/scada/s7_dos",
            "type": "auxiliary", "rank": 300, "disclosure_date": "2019-10-08",
            "path": "/modules/auxiliary/scanner/scada/s7_dos.rb",
            "references": ["CVE-2019-10929", "URL-https://example.org"]},
    }), encoding="utf-8")


def full_run(cfg, client):
    con = db.connect(cfg.db_path)
    rid = collect.collect(cfg, con, client)
    wanted = {r["cve"] for r in con.execute("SELECT DISTINCT cve FROM service_cves")}
    feeds.enrich(con, feeds.load(cfg, wanted))
    score.score_run(con, cfg.rules, rid)
    return con, rid


def by_ip(con, run_id):
    return {(r["ip"], r["port"]): r for r in con.execute("SELECT * FROM services WHERE last_run_id=?", (run_id,))}
