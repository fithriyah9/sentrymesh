"""Promote provable Candidates to typed Claims (Day 2).

A Claim is the Prover's unit of work, so promotion is strict: the
candidate's label must be a supported vuln class, the claimed file must
exist inside the intake snapshot, and the claim carries a real code
slice (the flagged line ± 2 lines) read from that snapshot. Candidates
that cannot be promoted are returned separately so the report can show
them as unprovable-for-now instead of dropping them.
"""
from __future__ import annotations

import re
from pathlib import Path

from sentrymesh.schemas import SEVERITIES, Claim
from sentrymesh.stage0.normalize import Candidate


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:80]


def _code_slice(target_dir: Path, rel_file: str, line: int) -> str:
    path = Path(target_dir) / rel_file
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    lo = max(0, line - 3)
    hi = min(len(lines), line + 2)
    return "\n".join(lines[lo:hi])


def candidates_to_claims(candidates: list[Candidate], target_dir: Path,
                         target_name: str) -> tuple[list[Claim], list[Candidate]]:
    claims: list[Claim] = []
    unprovable: list[Candidate] = []
    seen: set[tuple[str, str, int]] = set()
    for cand in candidates:
        if not cand.provable:
            unprovable.append(cand)
            continue
        key = (cand.label, cand.file, cand.line)
        if key in seen:
            continue
        seen.add(key)
        if not (Path(target_dir) / cand.file).is_file():
            unprovable.append(cand)
            continue
        severity = cand.severity if cand.severity in SEVERITIES else "medium"
        claims.append(Claim(
            claim_id=_slug(f"{target_name}-{cand.label}-{cand.file}-{cand.line}"),
            vuln_class=cand.label,
            file=cand.file,
            line=cand.line,
            description=cand.description or f"{cand.label} candidate from {cand.source_tool}",
            severity=severity,
            code_slice=_code_slice(target_dir, cand.file, cand.line),
        ))
    return claims, unprovable
