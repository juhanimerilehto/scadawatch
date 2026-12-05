"""MITRE CWE catalogue, parsed offline from the downloaded XML zip.

For each CWE we keep its name and up to two short mitigations, preferring the phases an
asset owner can act on (operation, configuration, patching) over design-time advice.
If a weakness lists no mitigations, its primary parent's are used.
"""
from __future__ import annotations

import json
import logging
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

log = logging.getLogger(__name__)

OWNER_PHASES = ["Operation", "System Configuration", "Patching and Maintenance", "Installation", "Policy"]
MAX_LEN = 280


def _text(el) -> str:
    return " ".join("".join(el.itertext()).split()) if el is not None else ""


def _short(s: str) -> str:
    if len(s) <= MAX_LEN:
        return s
    cut = s[:MAX_LEN].rsplit(" ", 1)[0]
    return cut.rstrip(",;:") + " ..."


def parse_zip(path: Path) -> dict[str, dict]:
    with zipfile.ZipFile(path) as z:
        name = next(n for n in z.namelist() if n.endswith(".xml"))
        root = ET.fromstring(z.read(name))
    ns = {"c": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {"c": ""}
    q = (lambda t: f"c:{t}") if ns["c"] else (lambda t: t)
    out: dict[str, dict] = {}
    for w in root.iter(f"{{{ns['c']}}}Weakness" if ns["c"] else "Weakness"):
        cid = f"CWE-{w.get('ID')}"
        mitigations = []
        for m in w.findall(f"{q('Potential_Mitigations')}/{q('Mitigation')}", ns):
            phases = [_text(p) for p in m.findall(q("Phase"), ns)]
            desc = _text(m.find(q("Description"), ns))
            if desc:
                mitigations.append({"phases": phases, "text": desc})
        parent = None
        for r in w.findall(f"{q('Related_Weaknesses')}/{q('Related_Weakness')}", ns):
            if r.get("Nature") == "ChildOf" and r.get("View_ID") == "1000" and r.get("Ordinal") == "Primary":
                parent = f"CWE-{r.get('CWE_ID')}"
                break
        out[cid] = {"name": w.get("Name", ""), "mitigations": mitigations, "parent": parent}
    return out


def _rank(m: dict) -> int:
    for i, phase in enumerate(OWNER_PHASES):
        if phase in m["phases"]:
            return i
    return len(OWNER_PHASES)


class Catalog:
    def __init__(self, data: dict[str, dict]):
        self.data = data

    @classmethod
    def load(cls, feeds_dir: Path) -> Catalog:
        """Load from the JSON cache, rebuilding it when the zip is newer."""
        zpath, cpath = feeds_dir / "cwe.xml.zip", feeds_dir / "cwe.json"
        if cpath.exists() and (not zpath.exists() or cpath.stat().st_mtime >= zpath.stat().st_mtime):
            return cls(json.loads(cpath.read_text(encoding="utf-8")))
        if not zpath.exists():
            log.warning("CWE catalogue missing (%s); CWE names and mitigations omitted", zpath)
            return cls({})
        try:
            data = parse_zip(zpath)
        except Exception as exc:
            log.error("CWE catalogue could not be parsed: %s", exc)
            return cls({})
        cpath.write_text(json.dumps(data), encoding="utf-8")
        log.info("CWE catalogue: %d weaknesses", len(data))
        return cls(data)

    def name(self, cwe_id: str) -> str:
        return (self.data.get(cwe_id) or {}).get("name", "")

    def mitigations(self, cwe_id: str, limit: int = 2) -> list[str]:
        seen = set()
        cur = cwe_id
        while cur and cur not in seen:
            seen.add(cur)
            entry = self.data.get(cur)
            if not entry:
                return []
            if entry["mitigations"]:
                ranked = sorted(entry["mitigations"], key=_rank)
                return [_short(m["text"]) for m in ranked[:limit]]
            cur = entry.get("parent")
        return []
