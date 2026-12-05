"""Abuse-contact resolution via RDAP (the structured successor of WHOIS).

The IANA bootstrap files map each IP block to its regional registry (RIPE, ARIN, ...). One
RDAP query per network is cached in SQLite and reused for every address in that range, so a
/24 full of PLCs costs a single lookup. Contacts are looked up only for services that would be
notified (priority at or above notify.min_priority).

Recipient precedence at notification time: config override (ASN or CIDR) > RDAP abuse contact >
contacts.fallback_email (for example your national CERT).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import sqlite3
import time

from .config import Config
from .db import days_ago, now

log = logging.getLogger(__name__)

PRIORITY_RANK = {"P1": 1, "P2": 2, "P3": 3}


def to_hex(ip: str) -> tuple[int, str]:
    addr = ipaddress.ip_address(ip)
    return addr.version, format(int(addr), "032x")


def _vcard_emails(entity: dict) -> list[tuple[str, str]]:
    """Return (email, type) pairs from an entity's vCard."""
    out = []
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) > 1:
        for prop in vcard[1]:
            if len(prop) >= 4 and prop[0] == "email":
                params = prop[1] or {}
                typ = params.get("type", "")
                typ = ",".join(typ) if isinstance(typ, list) else str(typ)
                out.append((str(prop[3]).strip(), typ.lower()))
    return out


def _walk(entities, depth=0):
    for e in entities or []:
        yield e, depth
        yield from _walk(e.get("entities"), depth + 1)


def abuse_email(rdap: dict) -> str | None:
    """Pick the abuse address: an entity with role 'abuse' first, then any email typed 'abuse'."""
    candidates: list[tuple[int, int, str]] = []
    for ent, depth in _walk(rdap.get("entities")):
        roles = [r.lower() for r in ent.get("roles") or []]
        for email, typ in _vcard_emails(ent):
            if "@" not in email:
                continue
            if "abuse" in roles:
                candidates.append((0, depth, email))
            elif "abuse" in typ:
                candidates.append((1, depth, email))
    if not candidates:
        return None
    return sorted(candidates)[0][2].lower()


def network_of(rdap: dict, ip: str) -> tuple[str, str, str]:
    """Return (start_hex, end_hex, cidr text) of the RDAP network; falls back to the single IP."""
    try:
        start = ipaddress.ip_address(rdap["startAddress"])
        end = ipaddress.ip_address(rdap["endAddress"])
    except (KeyError, ValueError):
        start = end = ipaddress.ip_address(ip)
    cidrs = []
    for c in rdap.get("cidr0_cidrs") or []:
        prefix = c.get("v4prefix") or c.get("v6prefix")
        if prefix:
            cidrs.append(f"{prefix}/{c.get('length')}")
    if not cidrs:
        try:
            cidrs = [str(n) for n in ipaddress.summarize_address_range(start, end)][:3]
        except (TypeError, ValueError):
            cidrs = []
    return format(int(start), "032x"), format(int(end), "032x"), " ".join(cidrs)


class Bootstrap:
    """IANA RDAP bootstrap: IP prefix -> registry base URL."""

    def __init__(self, v4: dict, v6: dict):
        self.entries: list[tuple[ipaddress._BaseNetwork, str]] = []
        for data in (v4, v6):
            for prefixes, urls in data.get("services", []):
                url = next((u for u in urls if u.startswith("https://")), urls[0] if urls else None)
                if not url:
                    continue
                for p in prefixes:
                    try:
                        self.entries.append((ipaddress.ip_network(p, strict=False), url))
                    except ValueError:
                        continue

    def base_for(self, ip: str) -> str | None:
        addr = ipaddress.ip_address(ip)
        best = None
        for net, url in self.entries:
            if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, url)
        return best[1] if best else None

    @classmethod
    def load(cls, cfg: Config, http) -> Bootstrap:
        conf = cfg.section("contacts")
        d = cfg.feeds_dir
        d.mkdir(parents=True, exist_ok=True)
        data = {}
        for key, fname in (("bootstrap_v4", "rdap_ipv4.json"), ("bootstrap_v6", "rdap_ipv6.json")):
            path = d / fname
            if not path.exists() or time.time() - path.stat().st_mtime > 30 * 86400:
                try:
                    r = http.get(conf[key])
                    r.raise_for_status()
                    path.write_bytes(r.content)
                except Exception as exc:
                    if not path.exists():
                        raise RuntimeError(f"RDAP bootstrap unavailable: {exc}") from exc
                    log.warning("RDAP bootstrap refresh failed (%s); using cached copy", exc)
            data[key] = json.loads(path.read_text(encoding="utf-8"))
        return cls(data["bootstrap_v4"], data["bootstrap_v6"])


def cached_contact(con: sqlite3.Connection, ip: str, fresh_after: str) -> sqlite3.Row | None:
    version, h = to_hex(ip)
    return con.execute(
        "SELECT * FROM contacts WHERE ip_version=? AND start_hex<=? AND end_hex>=? AND fetched>=? "
        "ORDER BY end_hex, start_hex DESC LIMIT 1",  # narrowest range first
        (version, h, h, fresh_after),
    ).fetchone()


def lookup(http, base: str, ip: str, delay: float) -> dict | None:
    url = base.rstrip("/") + f"/ip/{ip}"
    for attempt in range(3):
        time.sleep(delay)
        r = http.get(url, headers={"Accept": "application/rdap+json"})
        if r.status_code == 200:
            return r.json()
        if r.status_code == 404:
            return None
        if r.status_code in (429, 500, 502, 503, 504):
            wait = 15 * (attempt + 1)
            log.warning("RDAP %s for %s; retrying in %ds", r.status_code, ip, wait)
            time.sleep(wait)
            continue
        log.warning("RDAP %s for %s; skipped", r.status_code, ip)
        return None
    return None


def resolve(cfg: Config, con: sqlite3.Connection, run_id: int, http=None, bootstrap: Bootstrap | None = None) -> dict:
    """Attach a contact to every notifiable service of the run. Returns counters."""
    conf, nconf = cfg.section("contacts"), cfg.section("notify")
    max_rank = PRIORITY_RANK.get(nconf["min_priority"], 2)
    fresh_after = days_ago(float(conf["max_age_days"]))
    services = [
        s for s in con.execute("SELECT id, ip, priority FROM services WHERE last_run_id=?", (run_id,))
        if PRIORITY_RANK.get(s["priority"] or "P3", 3) <= max_rank
    ]
    stats = {"services": len(services), "cached": 0, "queried": 0, "no_abuse": 0, "failed": 0}
    if not services:
        return stats
    own_http = http is None
    if own_http:
        import httpx

        http = httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": "scadawatch/0.2"})
    try:
        for s in services:
            row = cached_contact(con, s["ip"], fresh_after)
            if row is None:
                if bootstrap is None:
                    bootstrap = Bootstrap.load(cfg, http)
                base = bootstrap.base_for(s["ip"])
                if not base:
                    stats["failed"] += 1
                    continue
                try:
                    data = lookup(http, base, s["ip"], float(conf["delay_seconds"]))
                except Exception as exc:
                    log.warning("RDAP lookup failed for %s: %s", s["ip"], exc)
                    data = None
                if data is None:
                    stats["failed"] += 1
                    continue
                stats["queried"] += 1
                start_h, end_h, cidr = network_of(data, s["ip"])
                version, _ = to_hex(s["ip"])
                email = abuse_email(data)
                if not email:
                    stats["no_abuse"] += 1
                con.execute(
                    "INSERT INTO contacts (ip_version, start_hex, end_hex, cidr, handle, name, country, "
                    "abuse_email, source, fetched) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(ip_version, start_hex, end_hex) DO UPDATE SET cidr=excluded.cidr, "
                    "handle=excluded.handle, name=excluded.name, country=excluded.country, "
                    "abuse_email=excluded.abuse_email, source=excluded.source, fetched=excluded.fetched",
                    (version, start_h, end_h, cidr, data.get("handle"), data.get("name"), data.get("country"),
                     email, base, now()),
                )
                row = cached_contact(con, s["ip"], fresh_after)
            else:
                stats["cached"] += 1
            if row is not None:
                con.execute("UPDATE services SET contact_id=? WHERE id=?", (row["id"], s["id"]))
        con.commit()
    finally:
        if own_http:
            http.close()
    log.info(
        "Contacts: %d services, %d from cache, %d RDAP queries, %d without abuse address, %d failed",
        stats["services"], stats["cached"], stats["queried"], stats["no_abuse"], stats["failed"],
    )
    return stats


def recipient_for(cfg: Config, service: sqlite3.Row | dict, contact_email: str | None) -> tuple[str | None, str]:
    """Return (email, source) for a service by override > RDAP > fallback."""
    conf = cfg.section("contacts")
    overrides = conf.get("overrides") or {}
    asn = (service["asn"] or "").upper()
    if asn and asn in {k.upper(): v for k, v in overrides.items()}:
        return {k.upper(): v for k, v in overrides.items()}[asn], "override"
    try:
        addr = ipaddress.ip_address(service["ip"])
        for key, email in overrides.items():
            if "/" in key:
                try:
                    if addr in ipaddress.ip_network(key, strict=False):
                        return email, "override"
                except ValueError:
                    continue
    except ValueError:
        pass
    if contact_email:
        return contact_email, "rdap"
    fb = (conf.get("fallback_email") or "").strip()
    return (fb, "fallback") if fb else (None, "none")
