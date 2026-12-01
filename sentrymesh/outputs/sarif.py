"""SARIF 2.1.0 export (Day 4).

One SARIF log per target, built from the two honest layers of the
pipeline:

* **Stage-0 candidates** — deterministic scanner findings, exported
  with their source tool and rule, *labelled as candidates* in
  ``properties`` (``stage0_only: true`` when no Prover class exists).
  A candidate is not a verdict and the export does not dress it as one.
* **Ledger entries** — claims the Prover judged by execution. The
  verdict travels in ``properties.verdict`` and in the message text;
  confirmed findings are ``error``, unresolved ``warning``, refuted
  ``note`` (they are exported too: a refuted finding in code scanning
  is how the kill is auditable downstream).

Severity maps to SARIF level as: critical/high -> error,
medium -> warning, low -> note.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from sentrymesh.schemas import LedgerEntry, Verdict
from sentrymesh.stage0.normalize import Candidate

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _level(severity: str) -> str:
    return _LEVELS.get(severity, "warning")


def _fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:32]


def _location(file: str, line: int) -> dict:
    return {"physicalLocation": {
        "artifactLocation": {"uri": file},
        "region": {"startLine": max(1, line)}}}


def build_sarif(target_name: str, candidates: list[Candidate],
                entries: list[LedgerEntry]) -> dict:
    rules: dict[str, dict] = {}
    results: list[dict] = []

    def rule(rule_id: str, name: str, help_text: str) -> None:
        if rule_id not in rules:
            rules[rule_id] = {"id": rule_id, "name": name,
                              "shortDescription": {"text": name},
                              "fullDescription": {"text": help_text}}

    for cand in candidates:
        rule_id = f"{cand.source_tool}/{cand.label}"
        rule(rule_id, f"{cand.source_tool}: {cand.label}",
             f"Stage-0 candidate from {cand.source_tool} (rule {cand.rule_id}). "
             "Candidates are deterministic findings, not verdicts.")
        results.append({
            "ruleId": rule_id,
            "level": _level(cand.severity),
            "message": {"text": cand.description or f"{cand.label} candidate"},
            "locations": [_location(cand.file, cand.line)],
            "partialFingerprints": {"sentrymeshCandidate": _fingerprint(cand.candidate_id)},
            "properties": {
                "origin": "stage0",
                "source_tool": cand.source_tool,
                "stage0_rule": cand.rule_id,
                "label": cand.label,
                "provable": cand.provable,
                "stage0_only": not cand.provable,
            },
        })

    for entry in entries:
        c = entry.claim
        rule_id = f"sentrymesh/{c.vuln_class}"
        rule(rule_id, f"SentryMesh Prover: {c.vuln_class}",
             "Claim judged by the Exploit-Prover: a PoC was executed in a "
             "sandbox; the verdict and its evidence are in properties.")
        level = {"confirmed-with-evidence": "error",
                 "unresolved": "warning",
                 "refuted-with-evidence": "note"}[entry.verdict.value]
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"[{entry.verdict.value}] {c.description} — {entry.reason}"},
            "locations": [_location(c.file, c.line)],
            "partialFingerprints": {"sentrymeshClaim": _fingerprint(c.claim_id)},
            "properties": {
                "origin": "prover",
                "claim_id": c.claim_id,
                "verdict": entry.verdict.value,
                "severity": c.severity,
                "sandbox_backend": entry.poc.sandbox_backend if entry.poc else None,
                "canary_hit": entry.poc.canary_hit if entry.poc else None,
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "SentryMesh",
                "version": "0.4.0-day4",
                "informationUri": "https://devpost.com/software/sentrymesh",
                "rules": sorted(rules.values(), key=lambda r: r["id"]),
            }},
            "results": results,
            "properties": {"target": target_name},
        }],
    }


def write_sarif(path: Path, target_name: str, candidates: list[Candidate],
                entries: list[LedgerEntry]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_sarif(target_name, candidates, entries), indent=2) + "\n")
    return path
