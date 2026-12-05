"""Threat vectors: CVSS vector decoding and the ATT&CK for ICS mapping from rules.yaml."""
from __future__ import annotations

from .config import Rules

# CVSS metrics in words (v2, v3.x and v4.0 share most abbreviations)
CVSS_METRICS = {
    "AV": ("Attack vector", {"N": "Network", "A": "Adjacent network", "L": "Local", "P": "Physical"}),
    "AC": ("Attack complexity", {"L": "Low", "H": "High", "M": "Medium"}),
    "AT": ("Attack requirements", {"N": "None", "P": "Present"}),
    "PR": ("Privileges required", {"N": "None", "L": "Low", "H": "High"}),
    "Au": ("Authentication", {"N": "None", "S": "Single", "M": "Multiple"}),
    "UI": ("User interaction", {"N": "None", "R": "Required", "P": "Passive", "A": "Active"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"N": "None", "L": "Low", "H": "High", "P": "Partial", "C": "Complete"}),
    "I": ("Integrity", {"N": "None", "L": "Low", "H": "High", "P": "Partial", "C": "Complete"}),
    "A": ("Availability", {"N": "None", "L": "Low", "H": "High", "P": "Partial", "C": "Complete"}),
    "VC": ("Confidentiality (vulnerable system)", {"N": "None", "L": "Low", "H": "High"}),
    "VI": ("Integrity (vulnerable system)", {"N": "None", "L": "Low", "H": "High"}),
    "VA": ("Availability (vulnerable system)", {"N": "None", "L": "Low", "H": "High"}),
    "SC": ("Confidentiality (subsequent systems)", {"N": "None", "L": "Low", "H": "High"}),
    "SI": ("Integrity (subsequent systems)", {"N": "None", "L": "Low", "H": "High"}),
    "SA": ("Availability (subsequent systems)", {"N": "None", "L": "Low", "H": "High"}),
}


def parse_vector(vector: str | None) -> dict[str, str]:
    """Return {abbreviation: value-letter} for a CVSS vector string."""
    out: dict[str, str] = {}
    for part in (vector or "").split("/"):
        if ":" in part and not part.startswith("CVSS"):
            k, v = part.split(":", 1)
            out[k] = v
    return out


def describe_vector(vector: str | None) -> list[tuple[str, str]]:
    """Return [(metric name, value in words)] for the base metrics present."""
    out = []
    for k, v in parse_vector(vector).items():
        if k in CVSS_METRICS:
            label, values = CVSS_METRICS[k]
            out.append((label, values.get(v, v)))
    return out


def vector_summary(vector: str | None) -> str:
    """Short phrase such as 'network, low complexity, no privileges, no user interaction'."""
    m = parse_vector(vector)
    parts = []
    av = {"N": "network", "A": "adjacent network", "L": "local", "P": "physical"}.get(m.get("AV", ""))
    if av:
        parts.append(av)
    if m.get("AC"):
        parts.append({"L": "low complexity", "H": "high complexity", "M": "medium complexity"}.get(m["AC"], ""))
    if m.get("PR") == "N" or m.get("Au") == "N":
        parts.append("no privileges")
    elif m.get("PR") in ("L", "H"):
        parts.append({"L": "low privileges", "H": "high privileges"}[m["PR"]])
    if m.get("UI") == "N":
        parts.append("no user interaction")
    elif m.get("UI"):
        parts.append("user interaction required")
    return ", ".join(p for p in parts if p)


def _is_network(vector: str | None) -> bool:
    return parse_vector(vector).get("AV") == "N"


def _availability_high(vector: str | None) -> bool:
    m = parse_vector(vector)
    return m.get("A") in ("H", "C") or m.get("VA") == "H"


def map_threats(rules: Rules, services: list[dict]) -> list[dict]:
    """Evaluate rules.threats against a host's services.

    services: dicts with 'protocol', 'unauthenticated', 'port', 'cves' (list of dicts with 'cve',
    'vector', 'cwes' (list), 'kev', 'exploit_count').
    Returns techniques that apply, each with the evidence that triggered it.
    """
    out = []
    for t in rules.threats:
        cond = t.get("when") or {}
        evidence: list[str] = []
        for s in services:
            where = f"{s['protocol']} on port {s['port']}"
            if cond.get("always"):
                evidence.append(f"{where} is reachable from the internet")
            if cond.get("unauthenticated") and s.get("unauthenticated"):
                evidence.append(f"{where} has no authentication")
            if s["protocol"] in (cond.get("protocols") or []):
                evidence.append(f"{where} supports this function")
            for c in s.get("cves") or []:
                if cond.get("public_exploit") and c.get("exploit_count"):
                    evidence.append(f"{c['cve']} has a public exploit")
                if cond.get("kev") and c.get("kev"):
                    evidence.append(f"{c['cve']} is known to be exploited (CISA KEV)")
                if cond.get("network_cve") and _is_network(c.get("vector")):
                    evidence.append(f"{c['cve']} is exploitable over the network")
                vec = c.get("vector")
                if cond.get("availability_cve") and _is_network(vec) and _availability_high(vec):
                    evidence.append(f"{c['cve']} has high availability impact")
                hit = sorted(set(c.get("cwes") or []) & set(cond.get("cwes") or []))
                if hit:
                    evidence.append(f"{c['cve']} is {', '.join(hit)}")
        if evidence:
            out.append({
                "id": t["id"], "name": t.get("name", ""), "tactic": t.get("tactic", ""),
                "url": f"https://attack.mitre.org/techniques/{t['id']}/",
                "evidence": list(dict.fromkeys(evidence)),
            })
    return out
