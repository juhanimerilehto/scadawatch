"""Notification drafts, human review and sending.

draft:  groups notifiable services by recipient, writes one .eml per recipient (body from the
        template, findings CSV attached) and a review.csv manifest. Nothing is sent.
send:   reads review.csv, sends only rows marked approved, records each send in SQLite and in
        the hash-chained audit log. --dry-run checks everything without connecting to SMTP.

Eligibility (per service in the run, priority at or above notify.min_priority):
  never notified                               -> yes
  priority now more severe than when notified  -> yes, even inside the cooldown
  changed since notified and cooldown passed   -> yes
  otherwise                                    -> no
"""
from __future__ import annotations

import csv
import hashlib
import io
import logging
import os
import re
import smtplib
import sqlite3
from collections import defaultdict
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formataddr, formatdate, make_msgid
from importlib import resources
from pathlib import Path
from string import Template

from . import audit
from .config import Config, ConfigError
from .contacts import PRIORITY_RANK, recipient_for
from .cwe import Catalog
from .db import days_ago, now

log = logging.getLogger(__name__)

MAX_BODY_SERVICES = 50
MAX_BODY_CVES = 3
APPROVED = {"y", "yes", "x", "1", "true", "ok", "kyllä", "k"}

ATTACH_COLUMNS = [
    "priority", "ip", "port", "transport", "protocol", "product", "version", "hostnames", "org", "asn",
    "shodan_last_seen", "cves", "kev_cves", "max_cvss", "max_epss", "public_exploit_cves", "cwes",
    "vendor_advisories", "reasons",
]


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:40] or "unknown"


def load_template(cfg: Config) -> tuple[str, str]:
    """Return (subject template, body template). The first line 'Subject: ...' is the subject."""
    rel = cfg.section("notify")["template"]
    path = cfg.path(rel)
    if path.exists():
        text = path.read_text(encoding="utf-8")
    else:
        text = (resources.files("scadawatch") / "templates" / "notify_template.txt").read_text(encoding="utf-8")
    first, _, body = text.partition("\n")
    if not first.lower().startswith("subject:"):
        raise ConfigError(f"Template {rel} must start with a 'Subject:' line")
    return first.split(":", 1)[1].strip(), body.lstrip("\n")


def eligible_services(cfg: Config, con: sqlite3.Connection, run_id: int) -> list[sqlite3.Row]:
    conf = cfg.section("notify")
    max_rank = PRIORITY_RANK.get(conf["min_priority"], 2)
    cooldown = days_ago(float(conf["cooldown_days"]))
    rows = con.execute(
        "SELECT s.*, c.abuse_email AS contact_email FROM services s "
        "LEFT JOIN contacts c ON c.id = s.contact_id WHERE s.last_run_id = ? ORDER BY s.priority, s.ip, s.port",
        (run_id,),
    ).fetchall()
    out = []
    for s in rows:
        rank = PRIORITY_RANK.get(s["priority"] or "P3", 3)
        if rank > max_rank:
            continue
        if s["notified_at"] is None:
            out.append(s)
        elif rank < PRIORITY_RANK.get(s["priority_notified"] or "P3", 3):
            out.append(s)
        elif s["status"] in ("changed", "escalated") and s["notified_at"] < cooldown:
            out.append(s)
    return out


def _cve_details(con: sqlite3.Connection, service_id: int) -> list[sqlite3.Row]:
    return con.execute(
        "SELECT sc.cve, COALESCE(n.cvss, sc.cvss) AS cvss, n.cwes, n.advisories, ci.kev, ci.epss, "
        "ci.exploitdb, ci.metasploit FROM service_cves sc "
        "LEFT JOIN cve_nvd n ON n.cve = sc.cve LEFT JOIN cve_intel ci ON ci.cve = sc.cve "
        "WHERE sc.service_id = ? ORDER BY ci.kev DESC, COALESCE(n.cvss, sc.cvss) DESC, ci.epss DESC",
        (service_id,),
    ).fetchall()


def _finding_block(s: sqlite3.Row, cves: list[sqlite3.Row], catalog: Catalog) -> str:
    what = " ".join(x for x in (s["product"], s["version"]) if x) or "unknown product"
    lines = [f"[{s['priority']}] {s['ip']}:{s['port']}/{s['transport']}  {s['protocol']}  {what}"]
    if s["hostnames"]:
        lines.append(f"     Hostnames: {s['hostnames']}")
    lines.append(f"     Seen by Shodan: {(s['shodan_ts'] or '')[:10]}")
    advisories: list[str] = []
    for c in cves[:MAX_BODY_CVES]:
        tags = []
        if c["kev"]:
            tags.append("CISA KEV")
        if c["cvss"] is not None:
            tags.append(f"CVSS {c['cvss']:.1f}")
        if c["epss"] is not None:
            tags.append(f"EPSS {c['epss']:.2f}")
        if (c["exploitdb"] or 0) + (c["metasploit"] or 0):
            tags.append("public exploit")
        for cw in (c["cwes"] or "").split()[:1]:
            name = catalog.name(cw)
            tags.append(f"{cw} {name}".strip())
        lines.append(f"     {c['cve']} ({', '.join(tags)})" if tags else f"     {c['cve']}")
        for url in (c["advisories"] or "").splitlines():
            if url and url not in advisories:
                advisories.append(url)
    if len(cves) > MAX_BODY_CVES:
        lines.append(f"     (+{len(cves) - MAX_BODY_CVES} more CVEs in the attached CSV)")
    for url in advisories[:3]:
        lines.append(f"     Vendor advisory: {url}")
    lines.append(f"     Why: {s['reasons']}")
    return "\n".join(lines)


def _attachment(services: list[sqlite3.Row], details: dict[int, list], catalog: Catalog) -> bytes:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=ATTACH_COLUMNS)
    w.writeheader()
    for s in services:
        cves = details[s["id"]]
        cvss = [c["cvss"] for c in cves if c["cvss"] is not None]
        epss = [c["epss"] for c in cves if c["epss"] is not None]
        cwes = sorted({cw for c in cves for cw in (c["cwes"] or "").split()})
        adv = []
        for c in cves:
            adv += [u for u in (c["advisories"] or "").splitlines() if u and u not in adv]
        w.writerow({
            "priority": s["priority"], "ip": s["ip"], "port": s["port"], "transport": s["transport"],
            "protocol": s["protocol"], "product": s["product"], "version": s["version"],
            "hostnames": s["hostnames"], "org": s["org"], "asn": s["asn"],
            "shodan_last_seen": s["shodan_ts"], "cves": " ".join(c["cve"] for c in cves),
            "kev_cves": " ".join(c["cve"] for c in cves if c["kev"]),
            "max_cvss": f"{max(cvss):.1f}" if cvss else "", "max_epss": f"{max(epss):.3f}" if epss else "",
            "public_exploit_cves": " ".join(
                c["cve"] for c in cves if (c["exploitdb"] or 0) + (c["metasploit"] or 0)
            ),
            "cwes": "; ".join(f"{cw} {catalog.name(cw)}".strip() for cw in cwes),
            "vendor_advisories": " ".join(adv[:5]), "reasons": s["reasons"],
        })
    return buf.getvalue().encode("utf-8-sig")


def draft(cfg: Config, con: sqlite3.Connection, run_id: int) -> Path:
    conf = cfg.section("notify")
    if not conf.get("sender_email") or not conf.get("sender_name"):
        raise ConfigError("Set notify.sender_name and notify.sender_email in config.yaml before drafting.")
    subject_t, body_t = load_template(cfg)
    catalog = Catalog.load(cfg.feeds_dir)
    services = eligible_services(cfg, con, run_id)
    out_dir = cfg.out_dir / "notify" / f"run{run_id:05d}"
    out_dir.mkdir(parents=True, exist_ok=True)

    groups: dict[str, list] = defaultdict(list)
    sources: dict[str, str] = {}
    unrouted = []
    for s in services:
        email, source = recipient_for(cfg, s, s["contact_email"])
        if email:
            groups[email.lower()].append(s)
            sources[email.lower()] = source
        else:
            unrouted.append(s)

    review_rows = []
    for n, (rcpt, items) in enumerate(sorted(groups.items()), start=1):
        details = {s["id"]: _cve_details(con, s["id"]) for s in items}
        orgs = sorted({s["org"] or "?" for s in items})
        asns = sorted({s["asn"] or "?" for s in items})
        counts = {p: sum(1 for s in items if s["priority"] == p) for p in ("P1", "P2", "P3")}
        draft_id = f"r{run_id:05d}-{n:03d}-{_slug(rcpt)}"
        blocks = [_finding_block(s, details[s["id"]], catalog) for s in items[:MAX_BODY_SERVICES]]
        if len(items) > MAX_BODY_SERVICES:
            blocks.append(f"(+{len(items) - MAX_BODY_SERVICES} more services in the attached CSV)")
        orgs_short = orgs[0] if len(orgs) == 1 else f"{orgs[0]} +{len(orgs) - 1}"
        values = {
            "count": len(items), "orgs": ", ".join(orgs), "orgs_short": orgs_short, "asns": ", ".join(asns),
            "p1": counts["P1"], "p2": counts["P2"], "p3": counts["P3"],
            "findings": "\n\n".join(blocks), "draft_id": draft_id,
            "sender_name": conf["sender_name"], "sender_org": conf.get("sender_org", ""),
            "sender_email": conf["sender_email"],
        }
        msg = EmailMessage(policy=policy.SMTP)
        prefix = (conf.get("subject_prefix") or "").strip()
        subject = Template(subject_t).safe_substitute(values)
        msg["Subject"] = f"{prefix} {subject}".strip()
        msg["From"] = formataddr((conf["sender_name"], conf["sender_email"]))
        msg["To"] = rcpt
        if conf.get("reply_to"):
            msg["Reply-To"] = conf["reply_to"]
        msg["X-Scadawatch-Ref"] = draft_id
        msg.set_content(Template(body_t).safe_substitute(values))
        msg.add_attachment(
            _attachment(items, details, catalog), maintype="text", subtype="csv",
            filename=f"scadawatch-findings-{draft_id}.csv",
        )
        raw = msg.as_bytes()
        path = out_dir / f"{draft_id}.eml"
        path.write_bytes(raw)
        sha = hashlib.sha256(raw).hexdigest()

        con.execute("UPDATE notifications SET status='superseded' WHERE recipient=? AND status='draft'", (rcpt,))
        con.execute(
            "INSERT INTO notifications (run_id, draft_id, recipient, subject, path, sha256, created) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(draft_id) DO UPDATE SET recipient=excluded.recipient, "
            "subject=excluded.subject, path=excluded.path, sha256=excluded.sha256, created=excluded.created, "
            "status='draft', sent_at=NULL, message_id=NULL",
            (run_id, draft_id, rcpt, msg["Subject"], str(path), sha, now()),
        )
        nid = con.execute("SELECT id FROM notifications WHERE draft_id=?", (draft_id,)).fetchone()[0]
        con.execute("DELETE FROM notification_items WHERE notification_id=?", (nid,))
        con.executemany(
            "INSERT INTO notification_items (notification_id, service_id, priority) VALUES (?, ?, ?)",
            [(nid, s["id"], s["priority"]) for s in items],
        )
        review_rows.append({
            "approve": "", "draft_id": draft_id, "recipient": rcpt, "source": sources[rcpt],
            "organisations": "; ".join(orgs), "asns": " ".join(asns), "services": len(items),
            "p1": counts["P1"], "p2": counts["P2"], "p3": counts["P3"],
            "kev_cves": " ".join(sorted({c["cve"] for d in details.values() for c in d if c["kev"]})),
            "file": path.name,
        })
    con.commit()

    review = out_dir / "review.csv"
    with review.open("w", encoding="utf-8-sig", newline="") as fh:
        fields = ["approve", "draft_id", "recipient", "source", "organisations", "asns", "services",
                  "p1", "p2", "p3", "kev_cves", "file"]
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(review_rows)
    if unrouted:
        with (out_dir / "unrouted.csv").open("w", encoding="utf-8-sig", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["priority", "ip", "port", "protocol", "org", "asn", "reason"])
            for s in unrouted:
                w.writerow([s["priority"], s["ip"], s["port"], s["protocol"], s["org"], s["asn"],
                            "no RDAP abuse contact, no override, no fallback_email"])
    audit.append(
        cfg.audit_path, "draft", run_id=run_id, drafts=len(review_rows),
        services=sum(r["services"] for r in review_rows), unrouted=len(unrouted), review=str(review),
    )
    log.info(
        "Drafted %d notifications covering %d services (%d without a recipient). Review: %s",
        len(review_rows), sum(r["services"] for r in review_rows), len(unrouted), review,
    )
    return review


def _smtp_settings(cfg: Config) -> dict:
    conf = cfg.section("smtp")
    host = os.environ.get(conf["host_env"], "").strip()
    if not host:
        raise ConfigError(f"SMTP host not set: put it in the environment variable {conf['host_env']}")
    return {
        "host": host,
        "port": int(os.environ.get(conf["port_env"], "587") or 587),
        "user": os.environ.get(conf["user_env"], ""),
        "password": os.environ.get(conf["password_env"], ""),
        "starttls": bool(conf.get("starttls", True)),
    }


def read_review(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as fh:
        sample = fh.read(4096)
        fh.seek(0)
        dialect = csv.Sniffer().sniff(sample, delimiters=",;") if sample else csv.excel
        return [r for r in csv.DictReader(fh, dialect=dialect)]


def send(cfg: Config, con: sqlite3.Connection, review_path: Path, dry_run: bool = False,
         assume_yes: bool = False, smtp_factory=None, confirm=input) -> dict:
    rows = read_review(review_path)
    approved = [r for r in rows if (r.get("approve") or "").strip().lower() in APPROVED]
    stats = {"approved": len(approved), "sent": 0, "skipped": 0, "failed": 0, "edited": 0}
    if not approved:
        log.info("No rows approved in %s (put 'yes' in the approve column)", review_path)
        return stats

    plan = []
    for r in approved:
        n = con.execute("SELECT * FROM notifications WHERE draft_id=?", (r["draft_id"],)).fetchone()
        if n is None:
            log.warning("%s: unknown draft; skipped", r["draft_id"])
            stats["skipped"] += 1
            continue
        if n["status"] != "draft":
            log.warning("%s: status is %s, not draft; skipped", r["draft_id"], n["status"])
            stats["skipped"] += 1
            continue
        path = Path(n["path"])
        if not path.exists():
            log.warning("%s: file %s missing; skipped", r["draft_id"], path)
            stats["skipped"] += 1
            continue
        raw = path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        edited = sha != n["sha256"]
        msg = BytesParser(policy=policy.SMTP).parsebytes(raw)
        if (msg["To"] or "").strip().lower() != n["recipient"].lower():
            log.warning("%s: To header was changed after drafting; skipped for safety", r["draft_id"])
            stats["skipped"] += 1
            continue
        plan.append((n, msg, sha, edited))

    if not plan:
        return stats
    print(f"{'DRY RUN: would send' if dry_run else 'About to send'} {len(plan)} notification(s):")
    for n, _msg, _, edited in plan:
        print(f"  {n['draft_id']}  ->  {n['recipient']}{'  (edited after drafting)' if edited else ''}")
    if dry_run:
        return stats
    if not assume_yes and confirm("Send now? [y/N] ").strip().lower() not in {"y", "yes"}:
        log.info("Cancelled; nothing sent")
        return stats

    smtp_conf = _smtp_settings(cfg)
    factory = smtp_factory or (lambda: smtplib.SMTP(smtp_conf["host"], smtp_conf["port"], timeout=60))
    with factory() as smtp:
        if smtp_conf["starttls"]:
            smtp.starttls()
        if smtp_conf["user"]:
            smtp.login(smtp_conf["user"], smtp_conf["password"])
        for n, msg, sha, edited in plan:
            if not msg["Message-ID"]:
                sender = cfg.section("notify").get("sender_email") or "scadawatch.local"
                msg["Message-ID"] = make_msgid(domain=sender.split("@")[-1])
            if not msg["Date"]:
                msg["Date"] = formatdate(localtime=True)
            try:
                smtp.send_message(msg)
            except Exception as exc:
                con.execute("UPDATE notifications SET status='failed' WHERE id=?", (n["id"],))
                con.commit()
                audit.append(cfg.audit_path, "send_failed", draft_id=n["draft_id"], recipient=n["recipient"],
                             error=str(exc))
                log.error("%s: send failed: %s", n["draft_id"], exc)
                stats["failed"] += 1
                continue
            ts = now()
            con.execute(
                "UPDATE notifications SET status='sent', sent_at=?, message_id=?, sha256=? WHERE id=?",
                (ts, msg["Message-ID"], sha, n["id"]),
            )
            items_rows = con.execute(
                "SELECT service_id, priority FROM notification_items WHERE notification_id=?", (n["id"],)
            ).fetchall()
            con.executemany(
                "UPDATE services SET notified_at=?, priority_notified=? WHERE id=?",
                [(ts, it["priority"], it["service_id"]) for it in items_rows],
            )
            con.commit()
            audit.append(cfg.audit_path, "sent", draft_id=n["draft_id"], recipient=n["recipient"],
                         message_id=msg["Message-ID"], sha256=sha, services=len(items_rows), edited=edited)
            stats["sent"] += 1
            stats["edited"] += int(edited)
            log.info("%s: sent to %s", n["draft_id"], n["recipient"])
    return stats
