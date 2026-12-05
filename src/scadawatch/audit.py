"""Append-only, hash-chained audit log (JSON Lines).

Each entry stores the SHA-256 of the previous entry, so editing or deleting a past line breaks
the chain and `scadawatch audit` reports where.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .db import now

GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _last_hash(path: Path) -> str:
    if not path.exists():
        return GENESIS
    last = None
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                last = line
    return json.loads(last)["hash"] if last else GENESIS


def append(log_path: Path, event: str, **data) -> dict:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"ts": now(), "event": event, "data": data, "prev": _last_hash(log_path)}
    entry["hash"] = _digest(entry)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
    return entry


def verify(path: Path) -> tuple[bool, int, str]:
    """Return (ok, entries checked, message)."""
    if not path.exists():
        return True, 0, "no audit log yet"
    prev = GENESIS
    n = 0
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, n, f"line {lineno}: not valid JSON"
            if entry.get("prev") != prev:
                return False, n, f"line {lineno}: chain broken (previous entry altered or removed)"
            if _digest(entry) != entry.get("hash"):
                return False, n, f"line {lineno}: entry altered"
            prev = entry["hash"]
            n += 1
    return True, n, f"{n} entries, chain intact"
