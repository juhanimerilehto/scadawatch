"""scadawatch command line."""
from __future__ import annotations

import argparse
import logging
import shutil
import sys
from importlib import resources
from pathlib import Path

from . import __version__, collect as collect_mod, db, feeds, report, score
from .config import ConfigError, load_config

log = logging.getLogger("scadawatch")


def cmd_init(args) -> int:
    dest = Path(args.dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for name in ("config.yaml", "rules.yaml"):
        target = dest / name
        if target.exists() and not args.force:
            log.info("exists, kept: %s", target)
            continue
        with resources.as_file(resources.files("scadawatch") / "templates" / name) as src:
            shutil.copyfile(src, target)
        log.info("wrote %s", target)
    log.info("Next: set SHODAN_API_KEY, edit shodan.scope in config.yaml, then run 'scadawatch estimate'.")
    return 0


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


def _enrich_and_score(cfg, con, run_id) -> None:
    wanted = {r["cve"] for r in con.execute("SELECT DISTINCT cve FROM service_cves")}
    n = feeds.enrich(con, feeds.load(cfg, wanted))
    log.info("Enriched %d distinct CVEs", n)
    score.score_run(con, cfg.rules, run_id)


def _run_id(con, args) -> int:
    rid = args.run or db.latest_run_id(con)
    if rid is None:
        raise ConfigError("No finished run in the database yet. Run 'scadawatch collect' first.")
    return rid


def cmd_collect(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    run_id = collect_mod.collect(cfg, con, collect_mod.get_client(cfg), force=args.force)
    print(run_id)
    return 0


def cmd_score(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    _enrich_and_score(cfg, con, _run_id(con, args))
    return 0


def cmd_report(args, cfg) -> int:
    con = db.connect(cfg.db_path)
    report.write(con, _run_id(con, args), cfg.out_dir, only_actionable=not args.all)
    return 0


def cmd_run(args, cfg) -> int:
    feeds.refresh(cfg)
    con = db.connect(cfg.db_path)
    run_id = collect_mod.collect(cfg, con, collect_mod.get_client(cfg), force=args.force)
    _enrich_and_score(cfg, con, run_id)
    report.write(con, run_id, cfg.out_dir, only_actionable=not args.all)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scadawatch",
        description="Passive ICS/SCADA exposure finder (Shodan + KEV/EPSS/exploit signals). Dry run only.",
    )
    p.add_argument("--version", action="version", version=f"scadawatch {__version__}")
    p.add_argument("-c", "--config", default="config.yaml", help="path to config.yaml (default: ./config.yaml)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="write config.yaml and rules.yaml templates")
    s.add_argument("dir", nargs="?", default=".")
    s.add_argument("--force", action="store_true", help="overwrite existing files")

    s = sub.add_parser("estimate", help="count results and query credits (free; fetches nothing)")
    s.add_argument("--scope", help="override shodan.scope, e.g. 'asn:AS1759' or 'country:SE'")

    s = sub.add_parser("feeds", help="download KEV, EPSS, Exploit-DB and Metasploit indexes if stale")
    s.add_argument("--force", action="store_true")

    s = sub.add_parser("collect", help="run the Shodan queries and store services")
    s.add_argument("--force", action="store_true", help="ignore the credit budget")
    s.add_argument("--scope", help="override shodan.scope for this run")

    for name, help_ in (("score", "enrich CVEs and assign priorities"), ("report", "write CSV and summary")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("--run", type=int, help="run id (default: latest)")
        if name == "report":
            s.add_argument("--all", action="store_true", help="include unchanged services")

    s = sub.add_parser("run", help="feeds + collect + score + report")
    s.add_argument("--force", action="store_true", help="ignore the credit budget")
    s.add_argument("--all", action="store_true", help="report unchanged services too")
    s.add_argument("--scope", help="override shodan.scope for this run")
    return p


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
        handler = {
            "estimate": cmd_estimate, "feeds": cmd_feeds, "collect": cmd_collect,
            "score": cmd_score, "report": cmd_report, "run": cmd_run,
        }[args.cmd]
        return handler(args, cfg)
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
