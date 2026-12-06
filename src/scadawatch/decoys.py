"""Decoy assessment: is an exposed "ICS" host a real installation, or a honeypot, lab or sensor?

Signals, per host in a run:
  hosting      the address belongs to a data-centre provider (Shodan's cloud field, or an ASN listed in
               rules.yaml decoys.hosting_asns). Shown as a label only: hosting alone proves nothing.
  clone        an identical banner on several hosts, for protocols whose banners carry a per-device
               serial number (S7). Real devices differ; honeypot templates repeat.
  simulator    a software server or honeypot framework identified itself (Pymodbus, Conpot, ...).
  emulator mix a data-centre host exposing a protocol combination typical of honeypot templates
               (e.g. Modbus and S7 on one rented server).

A host is a likely decoy when it has a clone, simulator or emulator-mix signal. With
filters.demote_decoys (default true) its services are scored P3, and the reason says why.
"""
from __future__ import annotations

import logging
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

    rows = con.execute(
        "SELECT id, ip, asn, protocol, hosting, banner_hash, simulator FROM services WHERE last_run_id=?", (run_id,)
    ).fetchall()
    hosting: dict[int, str | None] = {}
    by_host: dict[str, list] = defaultdict(list)
    for r in rows:
        provider = r["hosting"] or asns.get((r["asn"] or "").upper())
        hosting[r["id"]] = provider
        by_host[r["ip"]].append(r)

    clones: dict[str, int] = {}   # banner_hash -> number of hosts sharing it
    groups: dict[str, set] = defaultdict(set)
    for r in rows:
        if r["protocol"] in clone_protocols and r["banner_hash"]:
            groups[r["banner_hash"]].add(r["ip"])
    for h, ips in groups.items():
        if len(ips) >= min_hosts:
            clones[h] = len(ips)

    decoy_hosts = 0
    for services in by_host.values():
        reasons = []
        for s in services:
            if s["banner_hash"] in clones:
                reasons.append(f"identical {s['protocol']} banner, serial number included, on "
                               f"{clones[s['banner_hash']]} hosts")
            if s["simulator"]:
                reasons.append(f"software server or honeypot framework answers on {s['protocol']}")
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
