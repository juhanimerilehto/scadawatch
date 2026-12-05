"""MITRE CWE and CAPEC catalogues, parsed offline from the downloaded files.

CWE gives each weakness a name and its related CAPEC attack patterns. CAPEC gives each attack
pattern a name, likelihood of attack and typical severity. Together they answer "which known
attack patterns target this kind of weakness?" for every CVE on a host.
"""
from __future__ import annotations

import json
import logging
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

log = logging.getLogger(__name__)


def _ns(root) -> str:
    return root.tag.split("}")[0].strip("{") if root.tag.startswith("{") else ""


def _q(ns: str, tag: str) -> str:
    return f"{{{ns}}}{tag}" if ns else tag


def parse_cwe_zip(path: Path) -> dict[str, dict]:
    with zipfile.ZipFile(path) as z:
        name = next(n for n in z.namelist() if n.endswith(".xml"))
        root = ET.fromstring(z.read(name))
    ns = _ns(root)
    out: dict[str, dict] = {}
    for w in root.iter(_q(ns, "Weakness")):
        capec = [
            f"CAPEC-{r.get('CAPEC_ID')}"
            for r in w.iter(_q(ns, "Related_Attack_Pattern")) if r.get("CAPEC_ID")
        ]
        parent = None
        for r in w.iter(_q(ns, "Related_Weakness")):
            if r.get("Nature") == "ChildOf" and r.get("View_ID") == "1000" and r.get("Ordinal") == "Primary":
                parent = f"CWE-{r.get('CWE_ID')}"
                break
        out[f"CWE-{w.get('ID')}"] = {"name": w.get("Name", ""), "capec": capec, "parent": parent}
    return out


def parse_capec(path: Path) -> dict[str, dict]:
    root = ET.parse(path).getroot()
    ns = _ns(root)
    out: dict[str, dict] = {}
    for ap in root.iter(_q(ns, "Attack_Pattern")):
        if ap.get("Status") == "Deprecated":
            continue
        like = ap.find(_q(ns, "Likelihood_Of_Attack"))
        sev = ap.find(_q(ns, "Typical_Severity"))
        out[f"CAPEC-{ap.get('ID')}"] = {
            "name": ap.get("Name", ""),
            "likelihood": like.text.strip() if like is not None and like.text else "",
            "severity": sev.text.strip() if sev is not None and sev.text else "",
        }
    return out


def _cached(src: Path, cache: Path, parser) -> dict:
    if cache.exists() and (not src.exists() or cache.stat().st_mtime >= src.stat().st_mtime):
        return json.loads(cache.read_text(encoding="utf-8"))
    if not src.exists():
        log.warning("%s missing; its information is omitted from the map", src.name)
        return {}
    try:
        data = parser(src)
    except Exception as exc:
        log.error("%s could not be parsed: %s", src.name, exc)
        return {}
    cache.write_text(json.dumps(data), encoding="utf-8")
    return data


class Catalog:
    def __init__(self, cwe: dict[str, dict], capec: dict[str, dict] | None = None):
        self.cwe = cwe
        self.capec = capec or {}

    @classmethod
    def load(cls, feeds_dir: Path) -> Catalog:
        cwe = _cached(feeds_dir / "cwe.xml.zip", feeds_dir / "cwe.json", parse_cwe_zip)
        capec = _cached(feeds_dir / "capec.xml", feeds_dir / "capec.json", parse_capec)
        return cls(cwe, capec)

    def name(self, cwe_id: str) -> str:
        return (self.cwe.get(cwe_id) or {}).get("name", "")

    def attack_patterns(self, cwe_id: str) -> list[dict]:
        """CAPEC patterns for a CWE; if it lists none, those of its primary parent."""
        seen, cur = set(), cwe_id
        while cur and cur not in seen:
            seen.add(cur)
            entry = self.cwe.get(cur)
            if not entry:
                return []
            if entry.get("capec"):
                return [
                    {"id": cid, **self.capec.get(cid, {"name": "", "likelihood": "", "severity": ""}),
                     "via": cur}
                    for cid in entry["capec"]
                ]
            cur = entry.get("parent")
        return []
