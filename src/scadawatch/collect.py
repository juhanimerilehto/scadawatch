"""Collect stage: passive Shodan queries -> raw JSONL + normalised services in SQLite.

Only the Shodan API is contacted. No connection is ever made to a discovered host.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import math
import re
import sqlite3
from dataclasses import dataclass

from .config import Config
from .db import now
from .identity import identify, is_it_service

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
PAGE = 100  # results per Shodan page; one query credit each


class BudgetError(Exception):
    pass


@dataclass
class Estimate:
    name: str
    query: str
    total: int
    fetch: int
    credits: int


def get_client(cfg: Config):
    import shodan  # imported lazily so tests and offline commands need no key

    return shodan.Shodan(cfg.api_key())


def estimate(cfg: Config, client) -> list[Estimate]:
    """Use count() (free) to size each query and its credit cost."""
    limit = int(cfg.shodan.get("max_results_per_query", 500))
    out = []
    for q in cfg.queries:
        full = cfg.full_query(q["query"])
        total = int(client.count(full).get("total", 0))
        fetch = min(total, limit)
        out.append(Estimate(q["name"], full, total, fetch, math.ceil(fetch / PAGE)))
    return out


def _cves(banner: dict) -> dict[str, float | None]:
    vulns = banner.get("vulns") or {}
    out: dict[str, float | None] = {}
    if isinstance(vulns, dict):
        for cve, info in vulns.items():
            if CVE_RE.match(cve):
                cvss = info.get("cvss") if isinstance(info, dict) else None
                try:
                    out[cve.upper()] = float(cvss) if cvss is not None else None
                except (TypeError, ValueError):
                    out[cve.upper()] = None
    elif isinstance(vulns, list):
        out = {c.upper(): None for c in vulns if isinstance(c, str) and CVE_RE.match(c)}
    return out


def cloud_provider(banner: dict) -> str | None:
    """Shodan's cloud field names data-centre providers (e.g. {'provider': 'Hetzner', ...})."""
    cloud = banner.get("cloud")
    return (cloud.get("provider") or None) if isinstance(cloud, dict) else None


def banner_hash(data: str) -> str | None:
    """Hash of the banner text with whitespace normalised; None for banners too short to compare."""
    text = " ".join(data.split())
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:20] if len(text) >= 40 else None


def is_honeypot(banner: dict) -> bool:
    tags = [str(t).lower() for t in banner.get("tags") or []]
    return "honeypot" in tags


def normalise(banner: dict, cfg: Config) -> dict | None:
    """Map a Shodan banner to a service record, or None if it isn't ICS."""
    port = int(banner.get("port", 0))
    module = (banner.get("_shodan") or {}).get("module")
    proto, confidence = cfg.rules.classify(module, port)
    if proto is None or is_it_service(banner):
        return None
    ident = identify(banner, proto.name, cfg.rules)
    loc = banner.get("location") or {}
    cves = _cves(banner)
    rec = {
        "ip": banner.get("ip_str") or str(banner.get("ip", "")),
        "port": port,
        "transport": banner.get("transport") or "tcp",
        "protocol": proto.name,
        "confidence": confidence,
        "unauthenticated": int(proto.unauthenticated),
        "product": banner.get("product") or (ident.product if ident.model else ident.name or ident.product) or None,
        "version": banner.get("version") or ident.firmware or ident.raw_firmware or None,
        "device_vendor": ident.vendor or None,
        "device_model": ident.model or None,
        "device_order": ident.order or None,
        "firmware": ident.firmware or None,
        "identity": ident.name or None,
        "simulator": int(ident.simulator),
        "hosting": cloud_provider(banner),
        "banner_hash": banner_hash(banner.get("data") or ""),
        "serial_hash": hashlib.sha256(ident.serial.encode()).hexdigest()[:20] if len(ident.serial) >= 4 else None,
        "org": banner.get("org"),
        "isp": banner.get("isp"),
        "asn": banner.get("asn"),
        "hostnames": ",".join(banner.get("hostnames") or []),
        "country": loc.get("country_code"),
        "city": loc.get("city"),
        "shodan_ts": banner.get("timestamp"),
        "cves": cves,
    }
    fp_src = json.dumps(
        [rec["protocol"], rec["product"], rec["version"], rec["device_order"], rec["firmware"], sorted(cves)],
        sort_keys=True,
    )
    rec["fingerprint"] = hashlib.sha256(fp_src.encode()).hexdigest()[:16]
    return rec


def upsert(con: sqlite3.Connection, rec: dict, run_id: int) -> str:
    """Insert or update one service. Returns its status: new | changed | unchanged."""
    ts = now()
    row = con.execute(
        "SELECT id, fingerprint FROM services WHERE ip=? AND port=? AND transport=?",
        (rec["ip"], rec["port"], rec["transport"]),
    ).fetchone()
    cols = (
        "protocol", "confidence", "unauthenticated", "product", "version", "org", "isp",
        "asn", "hostnames", "country", "city", "shodan_ts", "fingerprint", "device_vendor", "device_model",
        "device_order", "firmware", "identity", "simulator", "hosting", "banner_hash", "serial_hash",
    )
    if row is None:
        status = "new"
        cur = con.execute(
            f"INSERT INTO services (ip, port, transport, {', '.join(cols)}, first_seen, last_seen, "
            f"last_run_id, status) VALUES (?, ?, ?, {', '.join('?' * len(cols))}, ?, ?, ?, ?)",
            (rec["ip"], rec["port"], rec["transport"], *[rec[c] for c in cols], ts, ts, run_id, status),
        )
        sid = cur.lastrowid
    else:
        sid = row["id"]
        status = "changed" if row["fingerprint"] != rec["fingerprint"] else "unchanged"
        con.execute(
            f"UPDATE services SET {', '.join(c + '=?' for c in cols)}, last_seen=?, last_run_id=?, "
            f"status=? WHERE id=?",
            (*[rec[c] for c in cols], ts, run_id, status, sid),
        )
        con.execute("DELETE FROM service_cves WHERE service_id=?", (sid,))
    con.executemany(
        "INSERT INTO service_cves (service_id, cve, cvss, source, match) VALUES (?, ?, ?, 'shodan', 'shodan')",
        [(sid, cve, cvss) for cve, cvss in rec["cves"].items()],
    )
    return status


def collect(cfg: Config, con: sqlite3.Connection, client, force: bool = False) -> int:
    """Run all queries within the credit budget. Returns the run id."""
    ests = estimate(cfg, client)
    credits = sum(e.credits for e in ests)
    budget = int(cfg.shodan.get("max_query_credits", 50))
    for e in ests:
        log.info("%-12s total=%-6d fetch=%-5d credits=%d  [%s]", e.name, e.total, e.fetch, e.credits, e.query)
    log.info("Estimated query credits: %d (budget %d)", credits, budget)
    if credits > budget and not force:
        raise BudgetError(
            f"Estimated {credits} credits exceeds max_query_credits={budget}. "
            "Narrow the scope, lower max_results_per_query, or pass --force."
        )
    try:
        remaining = int(client.info().get("query_credits", -1))
        if 0 <= remaining < credits and not force:
            raise BudgetError(f"Only {remaining} query credits left; this run needs about {credits}.")
    except BudgetError:
        raise
    except Exception as exc:  # info() is optional
        log.debug("Could not read account info: %s", exc)

    started = now()
    run_id = con.execute(
        "INSERT INTO runs (started, scope, credits_est) VALUES (?, ?, ?)",
        (started, cfg.shodan.get("scope", ""), credits),
    ).lastrowid
    con.commit()

    cfg.raw_dir.mkdir(parents=True, exist_ok=True)
    seen: set[tuple] = set()
    banners = 0
    honeypots = 0
    non_ics = 0
    failed: list[str] = []
    drop_honeypots = bool(cfg.section("filters").get("drop_honeypots", True))
    counts = {"new": 0, "changed": 0, "unchanged": 0}
    for e in ests:
        if e.fetch == 0:
            continue
        raw_path = cfg.raw_dir / f"run{run_id:05d}_{e.name}.jsonl.gz"
        got = 0
        try:
            with gzip.open(raw_path, "wt", encoding="utf-8") as raw:
                for i, banner in enumerate(client.search_cursor(e.query, minify=False)):
                    if i >= e.fetch:
                        break
                    raw.write(json.dumps(banner, default=str) + "\n")
                    banners += 1
                    got += 1
                    if drop_honeypots and is_honeypot(banner):
                        honeypots += 1
                        continue
                    rec = normalise(banner, cfg)
                    if rec is None:
                        if is_it_service(banner):
                            non_ics += 1
                        continue
                    key = (rec["ip"], rec["port"], rec["transport"])
                    if key in seen:  # same service returned by two queries
                        continue
                    seen.add(key)
                    counts[upsert(con, rec, run_id)] += 1
        except Exception as exc:  # one query failing (plan limits, network) must not sink the run
            con.commit()
            failed.append(e.name)
            log.error("%-12s failed after %d results: %s", e.name, got, exc)
            if got == 0:
                raw_path.unlink(missing_ok=True)
            continue
        con.commit()
        log.info("%-12s stored %s", e.name, raw_path.name)

    attempted = [e for e in ests if e.fetch > 0]
    if attempted and len(failed) == len(attempted) and banners == 0:
        raise RuntimeError(f"Every query failed ({', '.join(failed)}); run #{run_id} left unfinished.")
    con.execute(
        "UPDATE runs SET finished=?, banners=?, services=?, honeypots=?, non_ics=? WHERE id=?",
        (now(), banners, len(seen), honeypots, non_ics, run_id),
    )
    con.commit()
    log.info(
        "Run %d: %d banners, %d honeypots and %d IT services on ICS ports dropped, %d ICS services "
        "(new %d, changed %d, unchanged %d)",
        run_id, banners, honeypots, non_ics, len(seen), counts["new"], counts["changed"], counts["unchanged"],
    )
    if failed:
        log.warning("Queries that failed this run: %s", ", ".join(failed))
    return run_id


REPARSE_FIELDS = (
    "product", "version", "device_vendor", "device_model", "device_order", "firmware", "identity", "simulator",
    "hosting", "banner_hash", "serial_hash",
)


def reparse(cfg: Config, con: sqlite3.Connection, run_id: int) -> dict:
    """Re-read a run's stored raw banners with the current rules, without new Shodan queries.

    Updates identity, hosting and clone fields of the run's services; status and history are kept.
    """
    files = sorted(cfg.raw_dir.glob(f"run{run_id:05d}_*.jsonl.gz"))
    if not files:
        raise RuntimeError(f"No raw banner files for run #{run_id} in {cfg.raw_dir}")
    stats = {"banners": 0, "updated": 0}
    for path in files:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                stats["banners"] += 1
                rec = normalise(json.loads(line), cfg)
                if rec is None:
                    continue
                cur = con.execute(
                    f"UPDATE services SET {', '.join(f + '=?' for f in REPARSE_FIELDS)} "
                    "WHERE ip=? AND port=? AND transport=? AND last_run_id=?",
                    (*[rec[f] for f in REPARSE_FIELDS], rec["ip"], rec["port"], rec["transport"], run_id),
                )
                stats["updated"] += cur.rowcount
    con.commit()
    log.info("Reparsed run %d: %d banners read, %d services updated", run_id, stats["banners"], stats["updated"])
    return stats
