"""Device identity from the banner text, and the guards that keep non-ICS services out.

Shodan rarely assigns product identifiers (CPEs) to ICS banners, but the banners themselves name
the device: S7 banners carry the Siemens order number and firmware version; Modbus banners often
answer "Read Device Identification" with vendor, product and revision. This module extracts that
identity and matches it against the `identities` rules in rules.yaml, which name the NVD product
CPEs to check (see cpematch.py).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

S7_ORDER = re.compile(r"6ES7\s?\d{3}-\w{5}-\w{4}", re.I)
VERSION_TOKEN = re.compile(r"^[vVgG]?\d+(\.\d+)+\S*$")
FW_IN_LINE = re.compile(r"v\.?\s*(\d+(?:\.\d+)+)", re.I)

# Vendors seen in Modbus device identification, longest names first so prefixes don't win
MODBUS_VENDORS = sorted([
    "Schneider Electric", "Phoenix Contact GmbH & Co. KG", "Phoenix Contact", "AB Regin", "Danfoss", "ABB",
    "Siemens", "Rockwell Automation", "WAGO", "Beckhoff", "Moxa", "Honeywell", "Johnson Controls", "Eaton",
    "Mitsubishi Electric", "Omron", "Carlo Gavazzi", "Janitza", "Socomec", "Lumel", "Delta Electronics",
    "Advantech", "Pymodbus",
], key=len, reverse=True)

# Banners that are plainly IT services, whatever module Shodan's scanner tried
IT_PREFIXES = ("SSH-", "HTTP/", "<!DOCTYPE", "<html", "220 ", "220-", "+OK", "* OK", "RFB ")
IT_PRODUCTS = re.compile(
    r"openssh|dropbear|nginx|apache|lighttpd|proftpd|vsftpd|pure-ftpd|postfix|exim|microsoft-iis|iis\b|"
    r"openresty|caddy|plex|home assistant|screenconnect|node\.js|express|uvicorn|jetty|tomcat", re.I)
IT_CPE_VENDORS = re.compile(
    r"cpe:2\.3:a:(openbsd|f5|apache|lighttpd|proftpd|postfix|nginx|openresty|caddyserver|plex|"
    r"home-assistant|connectwise|nodejs|openjsf|expressjs|encode|jquery|microsoft):", re.I)


@dataclass
class Identity:
    vendor: str = ""
    model: str = ""
    order: str = ""            # Siemens order number (MLFB)
    firmware: str = ""         # normalised firmware version, e.g. '4.2.2'
    raw_firmware: str = ""     # as reported, e.g. 'V2.60' or '1.9.1-release+4975...'
    name: str = ""             # matched identity rule
    cpes: list[str] = field(default_factory=list)
    compare_versions: bool = True
    note: str = ""
    simulator: bool = False
    serial: str = ""           # device serial number, used only (hashed) for clone detection

    @property
    def product(self) -> str:
        return " ".join(x for x in (self.vendor, self.model) if x)


def is_it_service(banner: dict) -> bool:
    """True when a banner on an ICS port is evidently an IT service (SSH, HTTP, FTP, SMTP, VNC...)."""
    data = (banner.get("data") or "").lstrip()
    if data.startswith(IT_PREFIXES):
        return True
    if IT_PRODUCTS.search(banner.get("product") or ""):
        return True
    cpes = banner.get("cpe23") or banner.get("cpe") or []
    return any(IT_CPE_VENDORS.match(str(c)) for c in cpes)


def normalise_version(v: str) -> str:
    v = (v or "").strip()
    v = re.sub(r"^[vVgG]\.?\s*", "", v)
    m = re.match(r"\d+(?:\.\d+)*", v)
    return m.group(0) if m else ""


def _kv(data: str) -> dict[str, str]:
    out = {}
    for line in data.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out.setdefault(k.strip().lower(), v.strip())
    return out


def parse_s7(data: str) -> Identity:
    kv = _kv(data)
    ident = Identity(vendor="Siemens")
    for key in ("module", "basic hardware", "basic firmware"):
        m = S7_ORDER.search(kv.get(key, ""))
        if m:
            ident.order = re.sub(r"\s+", " ", m.group(0).upper()).replace("6ES7", "6ES7 ").replace("  ", " ")
            break
    fw_line = kv.get("basic firmware", "")
    m = FW_IN_LINE.search(fw_line)
    if m:
        ident.raw_firmware = m.group(0)
        ident.firmware = m.group(1)
    ident.model = kv.get("module type") or kv.get("module name") or ""
    ident.serial = " ".join((kv.get("serial number of module") or kv.get("serial number") or "").split())
    if not (ident.order or ident.firmware or ident.model):
        ident.vendor = ""      # S7 answered but disclosed nothing: not an identified device
    return ident


def parse_modbus(data: str) -> Identity:
    ident = Identity()
    for line in data.splitlines():
        line = line.strip()
        if not line.lower().startswith("-- device identification:"):
            continue
        text = line.split(":", 1)[1].strip()
        if not text or "(error)" in text.lower():
            return ident
        vendor = next((v for v in MODBUS_VENDORS if text.lower().startswith(v.lower())), "")
        rest = text[len(vendor):].strip() if vendor else text
        if not vendor:
            vendor, _, rest = text.partition(" ")
        tokens = rest.split()
        if tokens and VERSION_TOKEN.match(tokens[-1]):
            ident.raw_firmware = tokens[-1]
            ident.firmware = normalise_version(tokens[-1])
            tokens = tokens[:-1]
        ident.vendor = vendor.strip()
        ident.model = " ".join(tokens)
        if ident.model.lower() == ident.vendor.lower():                  # 'ABB ABB 3.0.2'
            ident.model = ""
        elif ident.model.lower().startswith(ident.vendor.lower() + " "):
            ident.model = ident.model[len(ident.vendor) + 1:]
        return ident
    return ident


def s7_variables(ident: Identity) -> dict[str, str]:
    """Template variables for Siemens rules: CPU slug and S7-1200 'c'/'fc' suffix."""
    out = {}
    if ident.model:
        slug = ident.model.lower().strip().replace(" ", "_").replace("/", "\\/")
        out["cpu_slug"] = slug if slug.startswith("cpu_") else f"cpu_{slug}"
    m = re.match(r"6ES7 21\d-1(\w)(\w)", ident.order or "")
    if m:
        out["s7_suffix"] = "fc" if m.group(2).upper() == "F" else "c"
    return out


def match_rules(ident: Identity, protocol: str, rules: list[dict]) -> Identity:
    """Find the first identities rule that fits and fill in the candidate CPEs."""
    for r in rules or []:
        if r.get("protocol") and r["protocol"] != protocol:
            continue
        variables: dict[str, str] = {}
        ok = True
        for field_name, value in (("vendor", ident.vendor), ("model", ident.model), ("order", ident.order)):
            pattern = r.get(field_name)
            if pattern is None:
                continue
            if field_name == "vendor":
                ok = value.lower().startswith(str(pattern).lower())
            else:
                m = re.search(pattern, value or "", re.I)
                ok = m is not None
                if m:
                    variables.update({k: v.lower() for k, v in m.groupdict().items() if v is not None})
            if not ok:
                break
        if not ok:
            continue
        variables.update(s7_variables(ident))
        cpes = []
        for t in r.get("cpes") or []:
            try:
                cpes.append(t.format(**variables))
            except (KeyError, IndexError):
                continue     # template needs a variable this banner doesn't provide
        ident.name = r.get("name", "")
        ident.cpes = list(dict.fromkeys(cpes))
        ident.compare_versions = bool(r.get("compare_versions", True))
        ident.note = r.get("note", "")
        break
    return ident


def identify(banner: dict, protocol: str, rules) -> Identity:
    """Parse the banner for its protocol, flag simulators and attach identity rules."""
    data = banner.get("data") or ""
    if protocol == "Siemens S7":
        ident = parse_s7(data)
    elif protocol == "Modbus":
        ident = parse_modbus(data)
    else:
        ident = Identity()
    if not ident.firmware and banner.get("version") and not ident.model:
        ident.raw_firmware = str(banner["version"])
        ident.firmware = normalise_version(str(banner["version"]))
    sims = getattr(rules, "simulators", None) or []
    haystack = " ".join([ident.vendor, ident.model, banner.get("product") or "", data[:400]])
    ident.simulator = any(re.search(p, haystack, re.I) for p in sims)
    if ident.vendor or ident.order:
        match_rules(ident, protocol, getattr(rules, "identities", None) or [])
    return ident
