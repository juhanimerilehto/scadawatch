"""Decoy assessment: is an exposed "ICS" host a real installation, or a honeypot, lab or sensor?

Signals, per host in a run:
  hosting      the address belongs to a data-centre provider: Shodan's cloud field, an ASN listed in
               rules.yaml decoys.hosting_asns, or an organisation/ISP name matching
               decoys.hosting_name_pattern. Shown as a label only: hosting alone proves nothing.
  clone        the same device serial number (S7) on several hosts, or an identical banner for
               protocols whose banners carry a serial. Real devices differ; honeypot templates repeat.
  profile      several multi-protocol hosts with an identical device profile (same protocols,
               ports, models and firmware): the signature of a deployed honeypot template.
  simulator    a software server or honeypot framework identified itself (Pymodbus, Conpot, ...).
  emulator mix a data-centre host exposing a protocol combination typical of honeypot templates
               (e.g. Modbus and S7 on one rented server).

A host is a likely decoy when it has a clone, simulator or emulator-mix signal. With
filters.demote_decoys (default true) its services are scored P3, and the reason says why.
"""
from __future__ import annotations

import logging
import re
import sqlite3
from collections import defaultdict

from .config import Config

log = logging.getLogger(__name__)


def assess(cfg: Config, con: sqlite3.Connection, run_id: int) -> dict:
    conf = cfg.rules.decoys or {}
    asns = {str(k).upper(): v for k, v in (conf.get("hosting_asns") or {}).items()}
    clone_protocols = set(conf.get("clone_protocols") or [])
    min_hosts = int(conf.get("clone_min_hosts", 2))
    mixes = [set(m) for m in conf.get("emulator_mix") or []]
    name_re = re.compile(conf["hosting_name_pattern"], re.I) if conf.get("hosting_name_pattern") else None
    profile_min = int(conf.get("profile_clone_min_hosts", 3))

    rows = con.execute(
        "SELECT id, ip, asn, org, isp, protocol, port, hosting, banner_hash, serial_hash, simulator, device_vendor, "
        "device_model, device_order, firmware FROM services WHERE last_run_id=?", (run_id,)
    ).fetchall()
    hosting: dict[int, str | None] = {}
    by_host: dict[str, list] = defaultdict(list)
    for r in rows:
        provider = r["hosting"] or asns.get((r["asn"] or "").upper())
        if not provider and name_re:
            provider = next((n for n in (r["org"], r["isp"]) if n and name_re.search(n)), None)
        hosting[r["id"]] = provider
        by_host[r["ip"]].append(r)

    def shared(key) -> dict[str, int]:
        groups: dict[str, set] = defaultdict(set)
        for r in rows:
            if r["protocol"] in clone_protocols and r[key]:
                groups[r[key]].add(r["ip"])
        return {h: len(ips) for h, ips in groups.items() if len(ips) >= min_hosts}

    clones = shared("banner_hash")      # identical banner -> number of hosts
    serials = shared("serial_hash")     # identical serial number -> number of hosts

    profiles: dict[tuple, list[str]] = defaultdict(list)
    for ip, services in by_host.items():
        identified = any(s["device_vendor"] or s["device_order"] for s in services)
        if len({s["protocol"] for s in services}) < 2 or not identified:
            continue
        key = tuple(sorted((s["protocol"], s["port"], s["device_vendor"] or "", s["device_model"] or "",
                            s["device_order"] or "", s["firmware"] or "") for s in services))
        profiles[key].append(ip)
    profile_of = {ip: len(ips) for ips in profiles.values() if len(ips) >= profile_min for ip in ips}

    decoy_hosts = 0
    for services in by_host.values():
        reasons = []
        for s in services:
            if s["serial_hash"] in serials:
                reasons.append(f"same {s['protocol']} serial number on {serials[s['serial_hash']]} hosts")
            elif s["banner_hash"] in clones:
                reasons.append(f"identical {s['protocol']} banner, serial number included, on "
                               f"{clones[s['banner_hash']]} hosts")
            if s["simulator"]:
                reasons.append(f"software server or honeypot framework answers on {s['protocol']}")
        ip = services[0]["ip"]
        if ip in profile_of:
            reasons.append(f"identical multi-protocol device profile on {profile_of[ip]} hosts")
        provider = next((hosting[s["id"]] for s in services if hosting[s["id"]]), None)
        protocols = {s["protocol"] for s in services}
        if provider and any(m <= protocols for m in mixes):
            reasons.append(f"{' + '.join(sorted(protocols))} on one data-centre server ({provider})")
        verdict = "; ".join(dict.fromkeys(reasons)) or None
        decoy_hosts += bool(verdict)
        for s in services:
            con.execute("UPDATE services SET hosting=?, decoy=? WHERE id=?", (provider, verdict, s["id"]))
    con.execute("UPDATE runs SET decoys=? WHERE id=?", (decoy_hosts, run_id))
    con.commit()
    hosted = sum(1 for services in by_host.values() if any(hosting[s["id"]] for s in services))
    log.info("Decoy check: %d of %d hosts in data centres, %d likely honeypots or sensors",
             hosted, len(by_host), decoy_hosts)
    return {"hosts": len(by_host), "hosted": hosted, "decoys": decoy_hosts}
