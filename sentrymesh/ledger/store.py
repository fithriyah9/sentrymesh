"""Objection ledger storage (Day 1: JSON file; rendered view is Day 3)."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from sentrymesh.schemas import LedgerEntry, Verdict


def summarize(entries: list[LedgerEntry]) -> dict:
    c = Counter(e.verdict.value for e in entries)
    total = len(entries)
    decided = c[Verdict.CONFIRMED.value] + c[Verdict.REFUTED.value]
    return {
        "claims": total,
        "confirmed": c[Verdict.CONFIRMED.value],
        "refuted": c[Verdict.REFUTED.value],
        "unresolved": c[Verdict.UNRESOLVED.value],
        "decided_rate": round(decided / total, 4) if total else 0.0,
        "pocs_executed": sum(len(e.attempts) for e in entries),
    }


def write_ledger(entries: list[LedgerEntry], path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"summary": summarize(entries), "entries": [e.to_dict() for e in entries]}
    path.write_text(json.dumps(doc, indent=2))
    return path


def read_ledger(path: Path) -> list[LedgerEntry]:
    doc = json.loads(Path(path).read_text())
    return [LedgerEntry.from_dict(d) for d in doc["entries"]]
