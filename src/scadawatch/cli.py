"""scadawatch command line."""
from __future__ import annotations

import argparse
import logging
import shutil
import sys
from importlib import resources
from pathlib import Path

from . import __version__, audit, contacts, db, feeds, notify, nvd, purge, report, score
from . import collect as collect_mod
from .config import ConfigError, load_config

log = logging.getLogger("scadawatch")

TEMPLATES = ("config.yaml", "rules.yaml", "notify_template.txt")


def cmd_init(args) -> int:
    dest = Path(args.dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for name in TEMPLATES:
        target = dest / name
        if target.exists() and not args.force:
            log.info("exists, kept: %s", target)
            continue
        with resources.as_file(resources.files("scadawatch") / "templates" / name) as src:
            shutil.copyfile(src, target)
        log.info("wrote %s", target)
    log.info("Next: set SHODAN_API_KEY, edit shodan.scope and notify.sender_* in config.yaml, "
             "then run 'scadawatch estimate'.")
    return 0


def _run_id(con, args) -> int:
    rid = getattr(args, "run", None) or db.latest_run_id(con)
    if rid is None:
        raise ConfigError("No finished run in the database yet. Run 'scadawatch collect' first.")
    return rid


def cmd_estimate(args, cfg) -> int:
    client = collect_mod.get_client(cfg)
    ests = collect_mod.estimate(cfg, client)
    total = 0
    print(f"{'query':<12} {'total':>8} {'fetch':>6} {'credits':>7}  full query")
    for e in ests:
        total += e.credits
        print(f"{e.name:<12} {e.total:>8} {e.fetch:>6} {e.credits:>7}  {e.query}")
    print(f"Estimated credits: {total} (budget {cfg.shodan.get('max_query_credits', 50)})")
    try:
        print(f"Credits left on the account: {client.info().get('query_credits')}")
    except Exception:
        pass
    return 0


def cmd_feeds(args, cfg) -> int:
    feeds.refresh(cfg, force=args.force)
    return 0


def cmd_collect(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    print(collect_mod.collect(cfg, con, collect_mod.get_client(cfg), force=args.force))
    return 0


def _score(cfg, con, run_id, use_nvd: bool) -> None:
    wanted = {r["cve"] for r in con.execute("SELECT DISTINCT cve FROM service_cves")}
    n = feeds.enrich(con, feeds.load(cfg, wanted))
    log.info("Feed intelligence for %d distinct CVEs", n)
    if use_nvd:
        nvd.enrich(cfg, con, run_id)
    score.score_run(con, cfg.rules, run_id)


def cmd_score(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    _score(cfg, con, _run_id(con, args), not args.no_nvd)
    return 0


def cmd_report(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    report.write(con, _run_id(con, args), cfg.out_dir, only_actionable=not args.all)
    return 0


def cmd_contacts(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    contacts.resolve(cfg, con, _run_id(con, args))
    return 0


def cmd_notify(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    if args.notify_cmd == "draft":
        review = notify.draft(cfg, con, _run_id(con, args))
        print(review)
        print("Open the .eml files next to it to read each draft. Put 'yes' in the approve column of the rows "
              "to send, save, then run: scadawatch notify send --review", review)
        return 0
    stats = notify.send(cfg, con, Path(args.review), dry_run=args.dry_run, assume_yes=args.yes)
    print(stats)
    return 0 if stats["failed"] == 0 else 1


def cmd_audit(args, cfg) -> int:
    ok, n, msg = audit.verify(cfg.audit_path)
    print(f"{'OK' if ok else 'FAILED'}: {msg} ({cfg.audit_path})")
    return 0 if ok else 1


def cmd_purge(args, cfg) -> int:
    purge.purge(cfg, db.connect(cfg.db_path), dry_run=args.dry_run)
    return 0


def cmd_status(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    runs = con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 5").fetchall()
    if not runs:
        print("No runs yet.")
        return 0
    print("Recent runs:")
    for r in runs:
        print(f"  #{r['id']:<4} {r['started'][:16]}  scope={r['scope']:<20} services={r['services']:<5} "
              f"banners={r['banners']}{'' if r['finished'] else '  (unfinished)'}")
    rid = db.latest_run_id(con)
    if rid:
        pr = {row[0]: row[1] for row in con.execute(
            "SELECT priority, COUNT(*) FROM services WHERE last_run_id=? GROUP BY priority", (rid,))}
        print(f"Latest run #{rid}: P1 {pr.get('P1', 0)}, P2 {pr.get('P2', 0)}, P3 {pr.get('P3', 0)}, "
              f"unscored {pr.get(None, 0)}")
    nt = {row[0]: row[1] for row in con.execute("SELECT status, COUNT(*) FROM notifications GROUP BY status")}
    print("Notifications: " + (", ".join(f"{k} {v}" for k, v in sorted(nt.items())) or "none"))
    print(f"NVD cache: {con.execute('SELECT COUNT(*) FROM cve_nvd').fetchone()[0]} CVEs, "
          f"RDAP cache: {con.execute('SELECT COUNT(*) FROM contacts').fetchone()[0]} networks")
    ok, n, msg = audit.verify(cfg.audit_path)
    print(f"Audit log: {'OK' if ok else 'FAILED'}, {msg}")
    return 0


def cmd_run(args, cfg) -> int:
    feeds.refresh(cfg)
    con = db.connect(cfg.db_path)
    run_id = collect_mod.collect(cfg, con, collect_mod.get_client(cfg), force=args.force)
    _score(cfg, con, run_id, not args.no_nvd)
    report.write(con, run_id, cfg.out_dir, only_actionable=not args.all)
    if args.no_notify:
        return 0
    nconf = cfg.section("notify")
    if not (nconf.get("sender_email") and nconf.get("sender_name")):
        log.info("Skipping contacts and drafts: notify.sender_name / sender_email not set")
        return 0
    contacts.resolve(cfg, con, run_id)
    review = notify.draft(cfg, con, run_id)
    log.info("Drafts ready for review: %s (nothing has been sent)", review)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scadawatch",
        description="Passive ICS/SCADA exposure finder and owner-notification tool (Shodan + KEV/EPSS/NVD).",
    )
    p.add_argument("--version", action="version", version=f"scadawatch {__version__}")
    p.add_argument("-c", "--config", default="config.yaml", help="path to config.yaml (default: ./config.yaml)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    s = sub.add_parser("init", help="write config.yaml, rules.yaml and notify_template.txt")
    s.add_argument("dir", nargs="?", default=".")
    s.add_argument("--force", action="store_true", help="overwrite existing files")

    s = sub.add_parser("estimate", help="count results and query credits (free; fetches nothing)")
    s.add_argument("--scope", help="override shodan.scope, e.g. 'asn:AS1759' or 'country:SE'")

    s = sub.add_parser("feeds", help="download KEV, EPSS, Exploit-DB, Metasploit and CWE if stale")
    s.add_argument("--force", action="store_true")

    s = sub.add_parser("collect", help="run the Shodan queries and store services")
    s.add_argument("--force", action="store_true", help="ignore the credit budget")
    s.add_argument("--scope", help="override shodan.scope for this run")

    s = sub.add_parser("score", help="enrich CVEs (feeds + NVD) and assign priorities")
    s.add_argument("--run", type=int, help="run id (default: latest)")
    s.add_argument("--no-nvd", action="store_true", help="skip NVD lookups")

    s = sub.add_parser("report", help="write CSV and Markdown summary")
    s.add_argument("--run", type=int)
    s.add_argument("--all", action="store_true", help="include unchanged services")

    s = sub.add_parser("contacts", help="resolve abuse contacts via RDAP for notifiable services")
    s.add_argument("--run", type=int)

    s = sub.add_parser("notify", help="draft notifications, or send the approved ones")
    nsub = s.add_subparsers(dest="notify_cmd", required=True)
    d = nsub.add_parser("draft", help="write .eml drafts and review.csv (sends nothing)")
    d.add_argument("--run", type=int)
    snd = nsub.add_parser("send", help="send drafts approved in review.csv")
    snd.add_argument("--review", required=True, help="path to the review.csv you edited")
    snd.add_argument("--dry-run", action="store_true", help="check everything, send nothing")
    snd.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    sub.add_parser("audit", help="verify the hash-chained audit log")

    s = sub.add_parser("purge", help="delete data past the retention periods")
    s.add_argument("--dry-run", action="store_true")

    sub.add_parser("status", help="recent runs, priorities, notifications, caches, audit state")

    s = sub.add_parser("run", help="feeds + collect + score + report + contacts + drafts (never sends)")
    s.add_argument("--force", action="store_true", help="ignore the credit budget")
    s.add_argument("--all", action="store_true", help="report unchanged services too")
    s.add_argument("--scope", help="override shodan.scope for this run")
    s.add_argument("--no-nvd", action="store_true", help="skip NVD lookups")
    s.add_argument("--no-notify", action="store_true", help="stop after the report")
    return p


HANDLERS = {
    "estimate": cmd_estimate, "feeds": cmd_feeds, "collect": cmd_collect, "score": cmd_score,
    "report": cmd_report, "contacts": cmd_contacts, "notify": cmd_notify, "audit": cmd_audit,
    "purge": cmd_purge, "status": cmd_status, "run": cmd_run,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )
    for noisy in ("httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    if args.cmd == "init":
        return cmd_init(args)
    try:
        cfg = load_config(args.config)
        if getattr(args, "scope", None):
            cfg.shodan["scope"] = args.scope.strip()
        return HANDLERS[args.cmd](args, cfg)
    except (ConfigError, collect_mod.BudgetError) as exc:
        log.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        log.error("interrupted")
        return 130
    except Exception as exc:
        if exc.__class__.__module__.startswith("shodan"):
            log.error("Shodan API error: %s", exc)
            return 3
        raise


if __name__ == "__main__":
    sys.exit(main())
