"""Load config.yaml and rules.yaml; resolve paths relative to the config file."""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

log = logging.getLogger(__name__)


class ConfigError(Exception):
    pass


# Sections added after v0.1 get defaults, so older config files keep working.
DEFAULTS: dict[str, dict] = {
    "nvd": {
        "enabled": True,
        "api_key_env": "NVD_API_KEY",
        "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "max_age_days": 30,
        "max_lookups_per_run": 300,
    },
    "contacts": {
        "enabled": True,
        "bootstrap_v4": "https://data.iana.org/rdap/ipv4.json",
        "bootstrap_v6": "https://data.iana.org/rdap/ipv6.json",
        "max_age_days": 90,
        "delay_seconds": 1.0,
        "min_priority": "P3",
    },
    "pocs": {
        "enabled": True,
        "url": "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json",
        "max_age_days": 7,
        "max_lookups_per_run": 500,
        "keep_top": 10,
        "delay_seconds": 0.2,
    },
    "retention": {"services_days": 180, "raw_days": 90, "maps_days": 365},
    "filters": {"drop_honeypots": True, "demote_decoys": True},
}


@dataclass
class Protocol:
    name: str
    modules: list[str]
    ports: list[int]
    unauthenticated: bool
    port_fallback: bool
    notes: str = ""


@dataclass
class Rules:
    protocols: list[Protocol]
    priority: dict
    threats: list[dict] = field(default_factory=list)
    identities: list[dict] = field(default_factory=list)
    simulators: list[str] = field(default_factory=list)
    decoys: dict = field(default_factory=dict)

    def protocol(self, name: str) -> Protocol | None:
        return next((p for p in self.protocols if p.name == name), None)

    def classify(self, module: str | None, port: int) -> tuple[Protocol | None, str]:
        """Return (protocol, confidence). Module match beats port match."""
        mod = (module or "").lower()
        if mod:
            for p in self.protocols:
                if any(mod == m or mod.startswith(m + "-") or mod.startswith(m + "_") for m in p.modules):
                    return p, "high"
            return None, ""  # Shodan identified a non-ICS service (e.g. https on 502)
        for p in self.protocols:
            if p.port_fallback and port in p.ports:
                return p, "low"
        return None, ""


@dataclass
class Config:
    base: Path
    shodan: dict
    queries: list[dict]
    feeds: dict
    storage: dict
    rules: Rules
    raw: dict = field(repr=False, default_factory=dict)

    def section(self, name: str) -> dict:
        merged = dict(DEFAULTS.get(name, {}))
        merged.update(self.raw.get(name) or {})
        return merged

    @property
    def audit_path(self) -> Path:
        return self.path(self.storage.get("audit", "data/audit.jsonl"))

    def path(self, rel: str) -> Path:
        p = Path(rel)
        return p if p.is_absolute() else (self.base / p)

    @property
    def db_path(self) -> Path:
        return self.path(self.storage["db"])

    @property
    def raw_dir(self) -> Path:
        return self.path(self.storage["raw_dir"])

    @property
    def out_dir(self) -> Path:
        return self.path(self.storage["out_dir"])

    @property
    def feeds_dir(self) -> Path:
        return self.path(self.feeds["dir"])

    def api_key(self) -> str:
        env = self.shodan.get("api_key_env", "SHODAN_API_KEY")
        key = os.environ.get(env, "").strip()
        if not key:
            raise ConfigError(f"Shodan API key not set: put it in the environment variable {env}")
        return key

    def full_query(self, q: str) -> str:
        scope = (self.shodan.get("scope") or "").strip()
        if not scope and not self.shodan.get("allow_global", False):
            raise ConfigError("shodan.scope is empty. Set a country/ASN/net scope, or allow_global: true.")
        return f"{q} {scope}".strip()


def _load_yaml(path: Path) -> dict:
    if not path.exists():
        raise ConfigError(f"File not found: {path}")
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _packaged_rules() -> dict:
    from importlib import resources

    text = (resources.files("scadawatch") / "templates" / "rules.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text) or {}


def load_rules(path: Path) -> Rules:
    data = _load_yaml(path)
    missing = [k for k in ("threats", "identities", "simulators", "decoys") if k not in data]
    if missing:
        packaged = _packaged_rules()
        for k in missing:
            data[k] = packaged.get(k)
        log.info("rules.yaml has no %s section(s); using the built-in defaults. "
                 "'scadawatch init --rules' refreshes the file.", ", ".join(missing))
        known = {p.get("name") for p in data.get("protocols", [])}
        new = [p["name"] for p in packaged.get("protocols", []) if p["name"] not in known]
        if new:
            log.info("Protocols in the latest rules template that your rules.yaml lacks: %s", ", ".join(new))
    protos = [
        Protocol(
            name=p["name"],
            modules=[m.lower() for m in p.get("modules", [])],
            ports=[int(x) for x in p.get("ports", [])],
            unauthenticated=bool(p.get("unauthenticated", False)),
            port_fallback=bool(p.get("port_fallback", False)),
            notes=str(p.get("notes", "")),
        )
        for p in data.get("protocols", [])
    ]
    if not protos:
        raise ConfigError(f"No protocols defined in {path}")
    return Rules(
        protocols=protos,
        priority=data.get("priority", {}),
        threats=data.get("threats") or [],
        identities=data.get("identities") or [],
        simulators=[str(x) for x in data.get("simulators") or []],
        decoys=data.get("decoys") or {},
    )


def load_config(path: str | Path) -> Config:
    path = Path(path).resolve()
    data = _load_yaml(path)
    for key in ("shodan", "queries", "feeds", "storage"):
        if key not in data:
            raise ConfigError(f"Missing '{key}' section in {path}")
    base = path.parent
    rules_path = Path(data.get("rules", "rules.yaml"))
    if not rules_path.is_absolute():
        rules_path = base / rules_path
    return Config(
        base=base,
        shodan=data["shodan"],
        queries=data["queries"],
        feeds=data["feeds"],
        storage=data["storage"],
        rules=load_rules(rules_path),
        raw=data,
    )
