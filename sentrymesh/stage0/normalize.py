"""Normalize RawFindings into Candidate records (Day 2).

A Candidate carries a semantic ``label``: either one of the Prover's
supported vuln classes (see ``schemas.SUPPORTED_VULN_CLASSES``) or a
Stage-0-only label (``hardcoded-secret``, ``vulnerable-dependency``).
Only supported-class candidates can become Claims; the rest stay visible
as candidates — reported, never silently dropped, and never dressed up
as verdicts.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sentrymesh.schemas import SUPPORTED_VULN_CLASSES
from sentrymesh.stage0.scanners import RawFinding

LABEL_HARDCODED_SECRET = "hardcoded-secret"
LABEL_VULNERABLE_DEPENDENCY = "vulnerable-dependency"
LABEL_UNKNOWN = "unknown"


@dataclass
class Candidate:
    candidate_id: str
    source_tool: str
    rule_id: str
    label: str
    file: str
    line: int
    severity: str
    description: str
    refs: list = field(default_factory=list)

    @property
    def provable(self) -> bool:
        return self.label in SUPPORTED_VULN_CLASSES

    def to_dict(self) -> dict:
        return {"candidate_id": self.candidate_id, "source_tool": self.source_tool,
                "rule_id": self.rule_id, "label": self.label, "file": self.file,
                "line": self.line, "severity": self.severity,
                "description": self.description, "refs": list(self.refs),
                "provable": self.provable}


def normalize(findings: list[RawFinding], target_name: str) -> list[Candidate]:
    out: list[Candidate] = []
    for i, f in enumerate(findings, 1):
        if f.tool == "semgrep":
            label = f.refs[0] if f.refs else LABEL_UNKNOWN
        elif f.tool == "gitleaks":
            label = LABEL_HARDCODED_SECRET
        elif f.tool == "osv-scanner":
            label = LABEL_VULNERABLE_DEPENDENCY
        else:
            label = LABEL_UNKNOWN
        out.append(Candidate(
            candidate_id=f"{target_name}-cand-{i:03d}",
            source_tool=f.tool, rule_id=f.rule_id, label=label,
            file=f.file, line=f.line,
            severity=f.severity or "medium",
            description=f.message,
            refs=list(f.refs) if f.tool == "osv-scanner" else [],
        ))
    return out
