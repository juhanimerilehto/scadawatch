"""scadawatch command line."""
from __future__ import annotations

import argparse
import logging
import shutil
import sys
from importlib import resources
from pathlib import Path

from . import __version__, audit, compare, contacts, cpematch, db, decoys, feeds, nvd, pocs, purge, report, score, vmap
from . import collect as collect_mod
from .config import ConfigError, load_config

log = logging.getLogger("scadawatch")

TEMPLATES = ("config.yaml", "rules.yaml")


def cmd_init(args) -> int:
    dest = Path(args.dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for name in TEMPLATES:
        target = dest / name
        if args.rules and name != "rules.yaml":
            continue
        if args.rules and target.exists():
            backup = target.with_suffix(".yaml.bak")
            shutil.copyfile(target, backup)
            log.info("backed up %s -> %s", target.name, backup.name)
        elif target.exists() and not args.force:
            log.info("exists, kept: %s", target)
            continue
        with resources.as_file(resources.files("scadawatch") / "templates" / name) as src:
            shutil.copyfile(src, target)
        log.info("wrote %s", target)
    log.info("Next: set SHODAN_API_KEY (and optionally NVD_API_KEY), edit shodan.scope in config.yaml, "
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
    run_id = collect_mod.collect(cfg, con, collect_mod.get_client(cfg), force=args.force)
    audit.append(cfg.audit_path, "collect", run_id=run_id, scope=cfg.shodan.get("scope", ""))
    print(run_id)
    return 0


def _score(cfg, con, run_id, use_nvd: bool = True, use_pocs: bool = True) -> None:
    if use_nvd:
        cpematch.match_run(cfg, con, run_id)
    wanted = {r["cve"] for r in con.execute("SELECT DISTINCT cve FROM service_cves")}
    n = feeds.enrich(con, feeds.load(cfg, wanted))
    log.info("Feed intelligence (KEV, EPSS, Exploit-DB, Metasploit) for %d distinct CVEs", n)
    if use_nvd:
        nvd.enrich(cfg, con, run_id)
    if use_pocs:
        pocs.enrich(cfg, con, run_id)
    decoys.assess(cfg, con, run_id)
    score.score_run(con, cfg.rules, run_id, bool(cfg.section("filters").get("demote_decoys", True)))


def cmd_score(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    _score(cfg, con, _run_id(con, args), not args.no_nvd, not args.no_poc)
    return 0


def cmd_report(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    report.write(con, _run_id(con, args), cfg.out_dir, only_actionable=not args.all)
    return 0


def cmd_contacts(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    contacts.resolve(cfg, con, _run_id(con, args))
    return 0


def cmd_reparse(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    collect_mod.reparse(cfg, con, _run_id(con, args))
    print("Now run 'scadawatch score' and 'scadawatch map' to apply the updated identities and decoy checks.")
    return 0


def cmd_map(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    out = vmap.write(cfg, con, _run_id(con, args), only_ip=args.ip)
    print(out / ("index.html" if not args.ip else f"hosts/{vmap.fname(args.ip)}.html"))
    return 0


def cmd_compare(args) -> int:
    a = compare.stats(compare.resolve_db(args.a), args.run_a)
    b = compare.stats(compare.resolve_db(args.b), args.run_b)
    print(compare.render(a, b, (args.name_a, args.name_b)))
    return 0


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
    ex = {row[0]: row[1] for row in con.execute("SELECT source, COUNT(*) FROM exploits GROUP BY source")}
    print(f"Known exploits: Exploit-DB {ex.get('exploitdb', 0)}, Metasploit {ex.get('metasploit', 0)}, "
          f"GitHub PoC {ex.get('github', 0)}")
    print(f"NVD cache: {con.execute('SELECT COUNT(*) FROM cve_nvd').fetchone()[0]} CVEs, "
          f"RDAP cache: {con.execute('SELECT COUNT(*) FROM contacts').fetchone()[0]} networks")
    ok, n, msg = audit.verify(cfg.audit_path)
    print(f"Audit log: {'OK' if ok else 'FAILED'}, {msg}")
    return 0


def cmd_run(args, cfg) -> int:
    feeds.refresh(cfg)
    con = db.connect(cfg.db_path)
    run_id = collect_mod.collect(cfg, con, collect_mod.get_client(cfg), force=args.force)
    audit.append(cfg.audit_path, "collect", run_id=run_id, scope=cfg.shodan.get("scope", ""))
    _score(cfg, con, run_id, not args.no_nvd, not args.no_poc)
    if not args.no_contacts:
        contacts.resolve(cfg, con, run_id)
    report.write(con, run_id, cfg.out_dir, only_actionable=not args.all)
    out = vmap.write(cfg, con, run_id)
    log.info("Open the map: %s", out / "index.html")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scadawatch",
        description="Passive ICS/SCADA exposure finder and per-host vulnerability mapper.",
    )
    p.add_argument("--version", action="version", version=f"scadawatch {__version__}")
    p.add_argument("-c", "--config", default="config.yaml", help="path to config.yaml (default: ./config.yaml)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    s = sub.add_parser("init", help="write config.yaml and rules.yaml templates")
    s.add_argument("dir", nargs="?", default=".")
    s.add_argument("--force", action="store_true", help="overwrite existing files")
    s.add_argument("--rules", action="store_true", help="refresh only rules.yaml to the latest template (keeps a .bak)")

    s = sub.add_parser("estimate", help="count results and query credits (free; fetches nothing)")
    s.add_argument("--scope", help="override shodan.scope, e.g. 'asn:AS1759' or 'country:SE'")
    s.add_argument("--query", action="append", metavar="NAME", help="only these queries from config (repeatable)")

    s = sub.add_parser("feeds", help="download KEV, EPSS, Exploit-DB, Metasploit, CWE and CAPEC if stale")
    s.add_argument("--force", action="store_true")

    s = sub.add_parser("collect", help="run the Shodan queries and store services")
    s.add_argument("--force", action="store_true", help="ignore the credit budget")
    s.add_argument("--scope", help="override shodan.scope for this run")
    s.add_argument("--query", action="append", metavar="NAME", help="only these queries from config (repeatable)")

    s = sub.add_parser("score", help="enrich CVEs (feeds, NVD, GitHub PoC index) and assign priorities")
    s.add_argument("--run", type=int, help="run id (default: latest)")
    s.add_argument("--no-nvd", action="store_true", help="skip NVD lookups")
    s.add_argument("--no-poc", action="store_true", help="skip GitHub PoC index lookups")

    s = sub.add_parser("report", help="write CSV and Markdown summary")
    s.add_argument("--run", type=int)
    s.add_argument("--all", action="store_true", help="include unchanged services")

    s = sub.add_parser("contacts", help="look up network owners via RDAP (information only)")
    s.add_argument("--run", type=int)

    s = sub.add_parser("reparse", help="re-read a run's stored raw banners with the current rules (no credits)")
    s.add_argument("--run", type=int)

    s = sub.add_parser("map", help="write the per-host vulnerability map (HTML + JSON)")
    s.add_argument("--run", type=int)
    s.add_argument("--ip", help="only this host")

    s = sub.add_parser("compare", help="compare two scopes side by side (real installations vs likely decoys)")
    s.add_argument("a", help="first database file or config.yaml")
    s.add_argument("b", help="second database file or config.yaml")
    s.add_argument("--run-a", type=int, help="run id in the first (default: latest)")
    s.add_argument("--run-b", type=int, help="run id in the second (default: latest)")
    s.add_argument("--name-a", default="A", help="column label, e.g. FI")
    s.add_argument("--name-b", default="B", help="column label, e.g. RU")

    sub.add_parser("audit", help="verify the hash-chained audit log")

    s = sub.add_parser("purge", help="delete data past the retention periods")
    s.add_argument("--dry-run", action="store_true")

    sub.add_parser("status", help="recent runs, priorities, known exploits, caches, audit state")

    s = sub.add_parser("run", help="feeds + collect + score + contacts + report + map")
    s.add_argument("--force", action="store_true", help="ignore the credit budget")
    s.add_argument("--all", action="store_true", help="report unchanged services too")
    s.add_argument("--scope", help="override shodan.scope for this run")
    s.add_argument("--query", action="append", metavar="NAME", help="only these queries from config (repeatable)")
    s.add_argument("--no-nvd", action="store_true", help="skip NVD lookups")
    s.add_argument("--no-poc", action="store_true", help="skip GitHub PoC index lookups")
    s.add_argument("--no-contacts", action="store_true", help="skip RDAP owner lookups")
    return p


HANDLERS = {
    "estimate": cmd_estimate, "feeds": cmd_feeds, "collect": cmd_collect, "score": cmd_score,
    "report": cmd_report, "contacts": cmd_contacts, "map": cmd_map, "reparse": cmd_reparse, "audit": cmd_audit,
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
    if args.cmd == "compare":
        try:
            return cmd_compare(args)
        except (ConfigError, RuntimeError) as exc:
            log.error("%s", exc)
            return 2
    try:
        cfg = load_config(args.config)
        if getattr(args, "scope", None):
            cfg.shodan["scope"] = args.scope.strip()
        if getattr(args, "query", None):
            names = {q["name"] for q in cfg.queries}
            unknown = [n for n in args.query if n not in names]
            if unknown:
                raise ConfigError(f"Unknown query name(s): {', '.join(unknown)}. Defined: {', '.join(sorted(names))}")
            cfg.queries = [q for q in cfg.queries if q["name"] in args.query]
        return HANDLERS[args.cmd](args, cfg)
    except (ConfigError, collect_mod.BudgetError, RuntimeError) as exc:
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
