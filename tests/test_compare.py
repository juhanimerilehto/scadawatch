"""scadawatch compare: real installations vs likely decoys, side by side."""
from __future__ import annotations

from helpers import RUN1, FakeShodan, full_run
from test_decoys import run as decoy_run

from scadawatch import cli, compare


def test_compare_separates_decoys(cfg, tmp_path, capsys):
    con, _, _ = decoy_run(cfg)                       # 3 likely decoys among 8 hosts
    a = compare.stats(cfg.db_path)
    assert a["decoy"]["hosts"] == 3 and a["real"]["hosts"] == 5
    assert a["real"]["P3 services"] == 0 and a["decoy"]["P3 services"] == a["decoy"]["ICS services"]
    text = compare.render(a, a, ("FI", "RU"))
    assert "FI  real" in text and "[3]" in text and "Device families, real installations (RU)" in text
    assert "203.0.113" not in text and "198.51.100" not in text        # aggregate only, no addresses


def test_cli_compare_accepts_config_and_db(cfg, capsys):
    full_run(cfg, FakeShodan(RUN1))
    cfgfile = str(cfg.base / "config.yaml")
    assert cli.main(["compare", cfgfile, str(cfg.db_path), "--name-a", "X", "--name-b", "Y"]) == 0
    out = capsys.readouterr().out
    assert "X  real" in out and "Y  DECOY" in out and "country:FI" in out
    assert cli.main(["compare", "missing.db", cfgfile]) == 2
