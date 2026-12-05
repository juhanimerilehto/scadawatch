from __future__ import annotations

import shutil
from importlib import resources

import pytest
from helpers import write_feeds

from scadawatch.config import load_config


@pytest.fixture
def cfg(tmp_path):
    for name in ("config.yaml", "rules.yaml"):
        with resources.as_file(resources.files("scadawatch") / "templates" / name) as src:
            shutil.copyfile(src, tmp_path / name)
    c = load_config(tmp_path / "config.yaml")
    c.queries = [{"name": "ics-tag", "query": "tag:ics"}, {"name": "modbus", "query": "port:502"}]
    write_feeds(c.feeds_dir)
    return c
