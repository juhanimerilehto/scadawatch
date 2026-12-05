"""v0.2: migrations, NVD, RDAP contacts, honeypots, notification drafts/sending, audit, purge."""
from __future__ import annotations

import csv
import json
import sqlite3
from email import policy
from email.parser import BytesParser

import pytest
from helpers import RUN1, FakeShodan, banner, full_run, write_feeds

from scadawatch import audit, cli, contacts, db, notify, nvd, purge, score
from scadawatch.config import ConfigError

# ---------------------------------------------------------------- helpers

def nvd_cve(cve_id, score, cwe="CWE-306", advisory="https://vendor.example/advisory-1", v4=None):
    metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "baseScore": score, "baseSeverity": "CRITICAL" if score >= 9 else "HIGH",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}
    if v4 is not None:
        metrics["cvssMetricV40"] = [{"type": "Primary", "cvssData": {"baseScore": v4, "baseSeverity": "HIGH"}}]
    return {
        "id": cve_id, "published": "2024-01-01T00:00:00", "metrics": metrics,
        "weaknesses": [{"description": [{"lang": "en", "value": cwe}, {"lang": "en", "value": "NVD-CWE-noinfo"}]}],
        "descriptions": [{"lang": "en", "value": f"Test description for {cve_id}"}],
        "references": [{"url": advisory, "tags": ["Vendor Advisory"]}, {"url": "https://x.example", "tags": []}],
    }


class FakeNvd:
    interval = 0.0

    def __init__(self, scores: dict[str, float]):
        self.scores = scores
        self.calls = []

    def get(self, cve_id):
        self.calls.append(cve_id)
        return nvd_cve(cve_id, self.scores[cve_id]) if cve_id in self.scores else None


class Resp:
    def __init__(self, status, data=None):
        self.status_code = status
        self._data = data
        self.content = json.dumps(data or {}).encode()

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def rdap_answer(start, end, abuse="abuse@example-isp.fi", name="EXAMPLE-NET", typed=True):
    noc_type = {"type": "abuse"} if typed else {}
    ents = [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Oy"]]]},
            {"roles": ["technical"], "vcardArray": ["vcard", [["email", noc_type, "text", "noc@example-isp.fi"]]]}]
    if abuse:
        ents.append({"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"],
                                                                   ["email", {}, "text", abuse]]]})
    return {"handle": "NET-1", "name": name, "country": "FI", "startAddress": start, "endAddress": end,
            "entities": ents}


class FakeHttp:
    BOOT4 = {"services": [[["192.0.0.0/8"], ["https://rdap.example-rir.net/rdap/"]],
                          [["198.0.0.0/8"], ["https://rdap.other-rir.net/"]]]}

    def __init__(self):
        self.calls = []

    def get(self, url, headers=None, **kw):
        self.calls.append(url)
        if url.endswith("ipv4.json"):
            return Resp(200, self.BOOT4)
        if url.endswith("ipv6.json"):
            return Resp(200, {"services": []})
        if "/ip/192.0.2." in url:
            return Resp(200, rdap_answer("192.0.2.0", "192.0.2.255"))
        if "/ip/198.51.100." in url:
            return Resp(200, rdap_answer("198.51.100.0", "198.51.100.255", abuse=None, typed=False))
        return Resp(404)


class FakeSMTP:
    def __init__(self, fail_for=()):
        self.sent = []
        self.fail_for = set(fail_for)
        self.tls = False

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        self.tls = True

    def login(self, u, p):
        pass

    def send_message(self, msg):
        if msg["To"] in self.fail_for:
            raise OSError("mailbox unavailable")
        self.sent.append(msg)


@pytest.fixture
def ncfg(cfg, monkeypatch):
    cfg.raw["notify"] = {"sender_name": "Test Sender", "sender_org": "Nordic Signal Research",
                         "sender_email": "sender@example.org", "min_priority": "P2", "cooldown_days": 30}
    cfg.raw["contacts"] = {"delay_seconds": 0}
    monkeypatch.setenv("SMTP_HOST", "smtp.example.org")
    monkeypatch.setattr(contacts.time, "sleep", lambda s: None)
    return cfg


def pipeline(cfg, results=RUN1, nvd_scores=None):
    con, rid = full_run(cfg, FakeShodan(results))
    if nvd_scores is not None:
        nvd.enrich(cfg, con, rid, client=FakeNvd(nvd_scores))
        score.score_run(con, cfg.rules, rid)
    contacts.resolve(cfg, con, rid, http=FakeHttp())
    return con, rid


def approve_all(review):
    rows = list(csv.DictReader(review.open(encoding="utf-8-sig")))
    for r in rows:
        r["approve"] = "yes"
    with review.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return rows


# ---------------------------------------------------------------- database

def test_migrates_v1_database(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(db.V1)
    con.execute("INSERT INTO meta(key, value) VALUES ('schema_version', '1')")
    con.execute("INSERT INTO services (ip, port, first_seen, last_seen) VALUES ('192.0.2.1', 502, 'a', 'a')")
    con.commit()
    con.close()
    con = db.connect(path)
    assert con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0] == str(db.SCHEMA_VERSION)
    assert con.execute("SELECT contact_id, priority_notified FROM services").fetchone() is not None
    assert con.execute("SELECT COUNT(*) FROM cve_nvd").fetchone()[0] == 0
    db.connect(path)  # idempotent


# ---------------------------------------------------------------- NVD

def test_nvd_parse_prefers_v31_and_vendor_advisories():
    rec = nvd.parse(nvd_cve("CVE-2024-0001", 9.8, v4=8.7))
    assert rec["cvss"] == 9.8 and rec["cvss_version"] == "3.1"
    assert rec["cwes"] == "CWE-306"
    assert rec["advisories"] == "https://vendor.example/advisory-1"
    only_v4 = nvd_cve("CVE-2024-0002", 0)
    only_v4["metrics"] = {"cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 8.7}}]}
    assert nvd.parse(only_v4)["cvss_version"] == "4.0"


def test_nvd_enrich_caches_and_raises_priority(ncfg):
    con, rid = full_run(ncfg, FakeShodan(RUN1))
    # Niagara (P3, Shodan CVSS 6.5) becomes P2 once NVD says 9.8
    client = FakeNvd({"CVE-2022-0001": 9.8, "CVE-2021-22779": 9.1})
    assert nvd.enrich(ncfg, con, rid, client=client) == 4      # 4 distinct CVEs in the run
    score.score_run(con, ncfg.rules, rid)
    row = con.execute("SELECT priority, reasons FROM services WHERE ip='198.51.100.5'").fetchone()
    assert row["priority"] == "P2" and "CVSS 9.8" in row["reasons"]
    assert con.execute("SELECT status FROM cve_nvd WHERE cve='CVE-2019-10929'").fetchone()[0] == "not_found"
    client2 = FakeNvd({})
    assert nvd.enrich(ncfg, con, rid, client=client2) == 0 and client2.calls == []   # all cached


def test_nvd_respects_lookup_limit_and_disable(ncfg):
    con, rid = full_run(ncfg, FakeShodan(RUN1))
    ncfg.raw["nvd"] = {"max_lookups_per_run": 2}
    assert nvd.enrich(ncfg, con, rid, client=FakeNvd({})) == 2
    ncfg.raw["nvd"] = {"enabled": False}
    assert nvd.enrich(ncfg, con, rid, client=FakeNvd({})) == 0


# ---------------------------------------------------------------- honeypots

def test_honeypots_are_dropped(ncfg):
    hp = banner("192.0.2.99", 502, "modbus", "Conpot")
    hp["tags"] = ["ics", "honeypot"]
    results = {"tag:ics": RUN1["tag:ics"] + [hp], "port:502": []}
    con, rid = full_run(ncfg, FakeShodan(results))
    assert con.execute("SELECT COUNT(*) FROM services WHERE ip='192.0.2.99'").fetchone()[0] == 0
    assert con.execute("SELECT honeypots FROM runs WHERE id=?", (rid,)).fetchone()[0] == 1


# ---------------------------------------------------------------- RDAP contacts

def test_abuse_email_prefers_abuse_role():
    assert contacts.abuse_email(rdap_answer("192.0.2.0", "192.0.2.255")) == "abuse@example-isp.fi"
    # without an abuse-role entity, an email typed 'abuse' is used
    assert contacts.abuse_email(rdap_answer("192.0.2.0", "192.0.2.255", abuse=None)) == "noc@example-isp.fi"
    # a plain technical email is never used as an abuse contact
    assert contacts.abuse_email(rdap_answer("192.0.2.0", "192.0.2.255", abuse=None, typed=False)) is None


def test_bootstrap_longest_prefix():
    b = contacts.Bootstrap({"services": [[["192.0.0.0/8"], ["https://a/"]], [["192.0.2.0/24"], ["https://b/"]]]},
                           {"services": []})
    assert b.base_for("192.0.2.5") == "https://b/"
    assert b.base_for("192.1.0.1") == "https://a/"
    assert b.base_for("10.0.0.1") is None


def test_resolve_caches_per_network(ncfg):
    con, rid = full_run(ncfg, FakeShodan(RUN1))
    http = FakeHttp()
    stats = contacts.resolve(ncfg, con, rid, http=http)
    ip_calls = [c for c in http.calls if "/ip/" in c]
    # notifiable (P1/P2): 192.0.2.10, .11, .21 (one /24) and 198.51.100.6 -> two RDAP queries
    assert len(ip_calls) == 2 and stats["cached"] == 2
    row = con.execute("SELECT c.abuse_email FROM services s JOIN contacts c ON c.id=s.contact_id "
                      "WHERE s.ip='192.0.2.21'").fetchone()
    assert row[0] == "abuse@example-isp.fi"


def test_recipient_precedence(ncfg):
    svc = {"ip": "192.0.2.10", "asn": "AS64500"}
    assert contacts.recipient_for(ncfg, svc, "abuse@x.fi") == ("abuse@x.fi", "rdap")
    ncfg.raw["contacts"]["overrides"] = {"192.0.2.0/24": "ot@x.fi"}
    assert contacts.recipient_for(ncfg, svc, "abuse@x.fi") == ("ot@x.fi", "override")
    ncfg.raw["contacts"]["overrides"] = {"as64500": "soc@x.fi"}
    assert contacts.recipient_for(ncfg, svc, "abuse@x.fi") == ("soc@x.fi", "override")
    ncfg.raw["contacts"]["overrides"] = {}
    assert contacts.recipient_for(ncfg, svc, None) == (None, "none")
    ncfg.raw["contacts"]["fallback_email"] = "cert@example.gov"
    assert contacts.recipient_for(ncfg, svc, None) == ("cert@example.gov", "fallback")


# ---------------------------------------------------------------- drafts

def test_draft_requires_sender(cfg):
    con, rid = full_run(cfg, FakeShodan(RUN1))
    with pytest.raises(ConfigError):
        notify.draft(cfg, con, rid)


def test_draft_groups_by_recipient_and_writes_eml(ncfg):
    con, rid = pipeline(ncfg, nvd_scores={"CVE-2021-22779": 9.1})
    review = notify.draft(ncfg, con, rid)
    rows = list(csv.DictReader(review.open(encoding="utf-8-sig")))
    assert len(rows) == 1 and rows[0]["recipient"] == "abuse@example-isp.fi"
    assert rows[0]["services"] == "3" and rows[0]["p1"] == "2"
    # 198.51.100.6 has no abuse address and no fallback -> unrouted
    unrouted = list(csv.DictReader((review.parent / "unrouted.csv").open(encoding="utf-8-sig")))
    assert [u["ip"] for u in unrouted] == ["198.51.100.6"]

    msg = BytesParser(policy=policy.default).parsebytes((review.parent / rows[0]["file"]).read_bytes())
    assert msg["To"] == "abuse@example-isp.fi" and msg["Subject"].startswith("[scadawatch]")
    body = msg.get_body(preferencelist=("plain",)).get_content()
    assert "Suosittelemme" in body and "We recommend" in body
    assert "192.0.2.10:502/tcp" in body and "CISA KEV" in body
    assert "Vendor advisory: https://vendor.example/advisory-1" in body
    assert "$" not in body.split("Data:")[0]                       # every placeholder filled
    att = next(msg.iter_attachments())
    assert att.get_filename().endswith(".csv") and "192.0.2.21" in att.get_content()
    assert 'event": "draft' in ncfg.audit_path.read_text(encoding="utf-8")


def test_fallback_routes_unrouted(ncfg):
    ncfg.raw["contacts"]["fallback_email"] = "cert@example.gov"
    con, rid = pipeline(ncfg)
    rows = list(csv.DictReader(notify.draft(ncfg, con, rid).open(encoding="utf-8-sig")))
    assert {r["recipient"]: r["source"] for r in rows} == {
        "abuse@example-isp.fi": "rdap", "cert@example.gov": "fallback"}


def test_min_priority_p1_only(ncfg):
    ncfg.raw["notify"]["min_priority"] = "P1"
    con, rid = pipeline(ncfg)
    rows = list(csv.DictReader(notify.draft(ncfg, con, rid).open(encoding="utf-8-sig")))
    assert rows[0]["services"] == "2" and rows[0]["p2"] == "0"


# ---------------------------------------------------------------- sending

def test_send_only_approved_and_track(ncfg):
    con, rid = pipeline(ncfg)
    review = notify.draft(ncfg, con, rid)
    smtp = FakeSMTP()
    # nothing approved yet
    assert notify.send(ncfg, con, review, assume_yes=True, smtp_factory=lambda: smtp)["sent"] == 0
    approve_all(review)
    stats = notify.send(ncfg, con, review, assume_yes=True, smtp_factory=lambda: smtp)
    assert stats["sent"] == 1 and len(smtp.sent) == 1 and smtp.tls
    assert smtp.sent[0]["Message-ID"].endswith("@example.org>")
    notified = con.execute("SELECT COUNT(*) FROM services WHERE notified_at IS NOT NULL").fetchone()[0]
    assert notified == 3
    assert con.execute("SELECT status FROM notifications").fetchone()[0] == "sent"
    ok, n, _ = audit.verify(ncfg.audit_path)
    assert ok and n == 2                                            # draft + sent
    # sending the same review again does nothing
    assert notify.send(ncfg, con, review, assume_yes=True, smtp_factory=lambda: smtp)["skipped"] == 1


def test_cooldown_and_escalation(ncfg):
    con, rid = pipeline(ncfg)
    review = notify.draft(ncfg, con, rid)
    approve_all(review)
    notify.send(ncfg, con, review, assume_yes=True, smtp_factory=FakeSMTP)
    # next week, same banners: only the never-routed OPC UA box is still pending
    con2, rid2 = pipeline(ncfg)
    assert [s["ip"] for s in notify.eligible_services(ncfg, con2, rid2)] == ["198.51.100.6"]
    # the Niagara box (P3, never notified) jumps to P2 via EPSS: it becomes eligible
    write_feeds(ncfg.feeds_dir, epss_high="0.50")
    con3, rid3 = pipeline(ncfg)
    assert [s["ip"] for s in notify.eligible_services(ncfg, con3, rid3)] == ["198.51.100.5", "198.51.100.6"]


def test_send_refuses_edited_recipient_and_supports_dry_run(ncfg):
    con, rid = pipeline(ncfg)
    review = notify.draft(ncfg, con, rid)
    rows = approve_all(review)
    eml = review.parent / rows[0]["file"]
    smtp = FakeSMTP()
    assert notify.send(ncfg, con, review, dry_run=True, smtp_factory=lambda: smtp)["sent"] == 0
    assert smtp.sent == []
    eml.write_bytes(eml.read_bytes().replace(b"To: abuse@example-isp.fi", b"To: someone@else.fi"))
    stats = notify.send(ncfg, con, review, assume_yes=True, smtp_factory=lambda: smtp)
    assert stats["skipped"] == 1 and smtp.sent == []


def test_send_failure_is_recorded(ncfg):
    con, rid = pipeline(ncfg)
    review = notify.draft(ncfg, con, rid)
    approve_all(review)
    stats = notify.send(ncfg, con, review, assume_yes=True,
                        smtp_factory=lambda: FakeSMTP(fail_for={"abuse@example-isp.fi"}))
    assert stats["failed"] == 1
    assert con.execute("SELECT status FROM notifications").fetchone()[0] == "failed"
    assert con.execute("SELECT COUNT(*) FROM services WHERE notified_at IS NOT NULL").fetchone()[0] == 0


def test_send_asks_for_confirmation(ncfg):
    con, rid = pipeline(ncfg)
    review = notify.draft(ncfg, con, rid)
    approve_all(review)
    smtp = FakeSMTP()
    notify.send(ncfg, con, review, smtp_factory=lambda: smtp, confirm=lambda prompt: "n")
    assert smtp.sent == []


def test_review_csv_with_semicolons(ncfg):
    """Excel in Finnish locale saves CSV with ';' separators."""
    con, rid = pipeline(ncfg)
    review = notify.draft(ncfg, con, rid)
    rows = approve_all(review)
    with review.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), delimiter=";")
        w.writeheader()
        w.writerows(rows)
    assert notify.send(ncfg, con, review, assume_yes=True, smtp_factory=FakeSMTP)["sent"] == 1


# ---------------------------------------------------------------- audit and purge

def test_audit_detects_tampering(tmp_path):
    log = tmp_path / "audit.jsonl"
    for i in range(3):
        audit.append(log, "event", n=i)
    assert audit.verify(log)[0]
    lines = log.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"n": 1', '"n": 9')
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, _, msg = audit.verify(log)
    assert not ok and "line 2" in msg
    lines = log.read_text(encoding="utf-8").splitlines()
    del lines[1]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not audit.verify(log)[0]


def test_purge_removes_old_services(ncfg):
    con, rid = pipeline(ncfg)
    con.execute("UPDATE services SET last_seen='2020-01-01T00:00:00+00:00' WHERE ip='192.0.2.21'")
    con.commit()
    assert purge.purge(ncfg, con, dry_run=True)["services"] == 1
    assert con.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 5
    purge.purge(ncfg, con)
    assert con.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 4
    assert con.execute("SELECT COUNT(*) FROM service_cves sc LEFT JOIN services s ON s.id=sc.service_id "
                       "WHERE s.id IS NULL").fetchone()[0] == 0


# ---------------------------------------------------------------- CLI

def test_cli_status_and_audit(ncfg, capsys):
    pipeline(ncfg)
    cfgfile = str(ncfg.base / "config.yaml")
    assert cli.main(["-c", cfgfile, "status"]) == 0
    assert "Latest run" in capsys.readouterr().out
    assert cli.main(["-c", cfgfile, "audit"]) == 0


def test_cli_init_writes_template(tmp_path):
    assert cli.main(["init", str(tmp_path)]) == 0
    assert (tmp_path / "notify_template.txt").read_text(encoding="utf-8").startswith("Subject:")


def test_escalation_bypasses_cooldown(ncfg):
    con, rid = pipeline(ncfg)
    review = notify.draft(ncfg, con, rid)
    approve_all(review)
    notify.send(ncfg, con, review, assume_yes=True, smtp_factory=FakeSMTP)
    # 192.0.2.21 (Modbus, notified as P2) now shows a KEV CVE -> P1, inside the cooldown
    run2 = {k: [dict(b) for b in v] for k, v in RUN1.items()}
    for b in run2["port:502"]:
        if b["ip_str"] == "192.0.2.21":
            b["vulns"] = {"CVE-2099-9999": {"cvss": 7.0}}
    con2, rid2 = pipeline(ncfg, results=run2)
    ips = [s["ip"] for s in notify.eligible_services(ncfg, con2, rid2)]
    assert "192.0.2.21" in ips
    row = con2.execute("SELECT priority, priority_notified FROM services WHERE ip='192.0.2.21'").fetchone()
    assert (row["priority"], row["priority_notified"]) == ("P1", "P2")
