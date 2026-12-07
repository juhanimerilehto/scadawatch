"""Compare two scopes (databases) side by side: real installations, with likely decoys kept apart.

Every metric counts likely real installations; what the decoy check removed (honeypots, labs,
sensors) is shown next to it in brackets, so nothing disappears silently. Output contains no
addresses, so it is fit for sharing as aggregate statistics.
"""
from __future__ import annotations

from pathlib import Path

from . import db
from .config import load_config

REAL, DECOY = "s.decoy IS NULL", "s.decoy IS NOT NULL"


def resolve_db(arg: str) -> Path:
    """Accept a database file or a config.yaml (whose storage.db is used)."""
    p = Path(arg)
    if p.suffix.lower() in (".yaml", ".yml"):
        return load_config(p).db_path
    return p


def stats(path: Path, run_id: int | None = None) -> dict:
    if not path.exists():
        raise RuntimeError(f"Database not found: {path}")
    c = db.connect(path)

    def q(sql, *args):
        return c.execute(sql, args).fetchone()[0]

    rid = run_id or q("SELECT MAX(id) FROM runs WHERE finished IS NOT NULL")
    if rid is None:
        raise RuntimeError(f"No finished run in {path}")
    run = c.execute("SELECT scope, banners, non_ics FROM runs WHERE id=?", (rid,)).fetchone()

    def metrics(group: str) -> dict:
        w = f"s.last_run_id={int(rid)} AND {group}"
        base = "FROM service_cves sc JOIN services s ON s.id = sc.service_id"
        intel = f"{base} JOIN cve_intel ci ON ci.cve = sc.cve"
        scored = f"sc.match != 'product_only' AND {w}"
        m = {
            "hosts": q(f"SELECT COUNT(DISTINCT ip) FROM services s WHERE {w}"),
            "ICS services": q(f"SELECT COUNT(*) FROM services s WHERE {w}"),
            "data-centre hosts": q(f"SELECT COUNT(DISTINCT ip) FROM services s WHERE hosting IS NOT NULL AND {w}"),
        }
        for p in ("P1", "P2", "P3"):
            m[f"{p} services"] = q(f"SELECT COUNT(*) FROM services s WHERE priority=? AND {w}", p)
        m["identified devices"] = q(
            f"SELECT COUNT(*) FROM services s WHERE (device_vendor IS NOT NULL OR device_order IS NOT NULL) AND {w}")
        m["matched to NVD"] = q(f"SELECT COUNT(*) FROM services s WHERE identity IS NOT NULL AND {w}")
        m["distinct CVEs"] = q(f"SELECT COUNT(DISTINCT sc.cve) {base} WHERE {scored}")
        m["KEV CVEs"] = q(f"SELECT COUNT(DISTINCT sc.cve) {intel} WHERE ci.kev = 1 AND {scored}")
        m["services with public exploit"] = q(
            f"SELECT COUNT(DISTINCT s.id) {intel} WHERE ci.exploitdb + ci.metasploit > 0 AND {scored}")
        return m

    def counted(sql: str) -> list[tuple[str, int]]:
        return [(r[0], r[1]) for r in c.execute(sql)]

    w_real = f"s.last_run_id={int(rid)} AND {REAL}"
    return {
        "run": rid,
        "head": {"scope": run["scope"], "run": f"#{rid}", "banners": run["banners"],
                 "IT services dropped": run["non_ics"] or 0},
        "real": metrics(REAL),
        "decoy": metrics(DECOY),
        "protocols": counted(f"SELECT protocol, COUNT(*) FROM services s WHERE {w_real} GROUP BY 1 ORDER BY 2 DESC"),
        "families": counted(f"SELECT identity, COUNT(*) FROM services s WHERE identity IS NOT NULL AND {w_real} "
                            "GROUP BY 1 ORDER BY 2 DESC LIMIT 8"),
    }


def _pct(key: str, m: dict) -> str:
    n = m[key]
    if key.endswith("services") and key != "ICS services" and m["ICS services"]:
        return f"{n} ({100 * n / m['ICS services']:.0f}%)"
    return str(n)


def render(a: dict, b: dict, names: tuple[str, str] = ("A", "B")) -> str:
    w = 32
    na, nb = names
    lines = [f"{'':<{w}}{na + '  real':>16}{na + '  DECOY':>12}{nb + '  real':>16}{nb + '  DECOY':>12}",
             "-" * (w + 56)]
    for k in a["head"]:
        lines.append(f"{k:<{w}}{str(a['head'][k]):>28}{str(b['head'][k]):>28}")
    lines.append("-" * (w + 56))
    for k in a["real"]:
        da = f"[{a['decoy'][k]}]" if a["decoy"][k] else "-"
        db_ = f"[{b['decoy'][k]}]" if b["decoy"][k] else "-"
        lines.append(f"{k:<{w}}{_pct(k, a['real']):>16}{da:>12}{_pct(k, b['real']):>16}{db_:>12}")
    lines += [
        "-" * (w + 56),
        "real    = likely real installations; percentages are of their ICS services.",
        "[DECOY] = likely honeypots, labs or sensors (scored P3), excluded from the real figures.",
    ]
    for title, key in (("Protocols", "protocols"), ("Device families", "families")):
        for name, data in ((na, a), (nb, b)):
            lines.append(f"\n{title}, real installations ({name}):")
            lines += [f"  {n:>4}  {label}" for label, n in data[key]] or ["     -"]
    return "\n".join(lines)
