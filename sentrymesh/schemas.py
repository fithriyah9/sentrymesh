"""Typed evidence schemas for SentryMesh.

Every object that crosses a stage boundary is one of these dataclasses.
They are JSON-serializable (``to_dict`` / ``from_dict``) and validated on
construction: a malformed object raises ``SchemaError`` instead of silently
passing through.
"""
from __future__ import annotations

import enum
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Optional


class SchemaError(ValueError):
    """Raised when an evidence object fails validation."""


SUPPORTED_VULN_CLASSES = ("path-traversal", "pickle-deserialization", "js-path-traversal")
SEVERITIES = ("low", "medium", "high", "critical")
SANDBOX_BACKENDS = ("docker", "prover-lite")


class Verdict(str, enum.Enum):
    CONFIRMED = "confirmed-with-evidence"
    REFUTED = "refuted-with-evidence"
    UNRESOLVED = "unresolved"


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise SchemaError(msg)


def _is_str(v: Any) -> bool:
    return isinstance(v, str)


@dataclass
class Claim:
    claim_id: str
    vuln_class: str
    file: str
    line: int
    description: str
    severity: str
    code_slice: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        for name in ("claim_id", "vuln_class", "file", "description", "severity", "code_slice"):
            _require(_is_str(getattr(self, name)), f"Claim.{name} must be a string")
        _require(bool(self.claim_id.strip()), "Claim.claim_id must be non-empty")
        _require(self.vuln_class in SUPPORTED_VULN_CLASSES,
                 f"Claim.vuln_class {self.vuln_class!r} not in {SUPPORTED_VULN_CLASSES}")
        _require(self.severity in SEVERITIES, f"Claim.severity {self.severity!r} not in {SEVERITIES}")
        _require(isinstance(self.line, int) and not isinstance(self.line, bool) and self.line > 0,
                 "Claim.line must be a positive int")
        _require(not self.file.startswith("/") and ".." not in self.file.replace("\\", "/").split("/"),
                 "Claim.file must be a relative path inside the target (no '..', not absolute)")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Claim":
        _require(isinstance(d, dict), "Claim must be a JSON object")
        keys = {"claim_id", "vuln_class", "file", "line", "description", "severity", "code_slice"}
        missing = keys - d.keys()
        _require(not missing, f"Claim missing fields: {sorted(missing)}")
        return cls(**{k: d[k] for k in keys})


@dataclass
class PoCResult:
    exit_code: Optional[int]
    stdout: str
    stderr: str
    canary_hit: bool
    duration_s: float
    transcript: str
    # Which isolation backend actually executed this PoC. Never defaulted
    # to "docker": the sandbox manager must set it from what really ran.
    sandbox_backend: str
    timed_out: bool = False
    canary_token: str = ""
    canary_location: str = ""  # where the token was observed: "stdout" / "scratch:<file>" / ""

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _require(self.exit_code is None or (isinstance(self.exit_code, int) and not isinstance(self.exit_code, bool)),
                 "PoCResult.exit_code must be int or None")
        for name in ("stdout", "stderr", "transcript", "canary_token", "canary_location"):
            _require(_is_str(getattr(self, name)), f"PoCResult.{name} must be a string")
        _require(isinstance(self.canary_hit, bool), "PoCResult.canary_hit must be bool")
        _require(isinstance(self.timed_out, bool), "PoCResult.timed_out must be bool")
        _require(isinstance(self.duration_s, (int, float)) and self.duration_s >= 0,
                 "PoCResult.duration_s must be a non-negative number")
        _require(self.sandbox_backend in SANDBOX_BACKENDS,
                 f"PoCResult.sandbox_backend {self.sandbox_backend!r} not in {SANDBOX_BACKENDS}")
        _require(not self.canary_hit or bool(self.canary_location),
                 "PoCResult.canary_hit requires canary_location")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "PoCResult":
        _require(isinstance(d, dict), "PoCResult must be a JSON object")
        return cls(**d)


@dataclass
class LedgerEntry:
    claim: Claim
    poc: Optional[PoCResult]
    verdict: Verdict
    counter_evidence: list = field(default_factory=list)
    reason: str = ""
    # All PoC attempts (revisions) for this claim, in order; ``poc`` is the
    # attempt the verdict rests on.
    attempts: list = field(default_factory=list)

    def __post_init__(self) -> None:
        if isinstance(self.verdict, str) and not isinstance(self.verdict, Verdict):
            self.verdict = Verdict(self.verdict)
        self.validate()

    def validate(self) -> None:
        _require(isinstance(self.claim, Claim), "LedgerEntry.claim must be a Claim")
        _require(self.poc is None or isinstance(self.poc, PoCResult), "LedgerEntry.poc must be PoCResult or None")
        _require(isinstance(self.verdict, Verdict), "LedgerEntry.verdict must be a Verdict")
        _require(isinstance(self.counter_evidence, list) and all(_is_str(x) for x in self.counter_evidence),
                 "LedgerEntry.counter_evidence must be a list of strings")
        _require(_is_str(self.reason) and bool(self.reason.strip()), "LedgerEntry.reason must be a non-empty string")
        _require(all(isinstance(a, PoCResult) for a in self.attempts), "LedgerEntry.attempts must be PoCResults")
        # Evidence rules: a verdict other than unresolved must rest on an executed PoC.
        if self.verdict is Verdict.CONFIRMED:
            _require(self.poc is not None and self.poc.canary_hit,
                     "confirmed-with-evidence requires a PoC with a canary hit")
        if self.verdict is Verdict.REFUTED:
            _require(self.poc is not None and not self.poc.canary_hit and not self.poc.timed_out,
                     "refuted-with-evidence requires a clean PoC run without canary hit")
            _require(bool(self.counter_evidence), "refuted-with-evidence requires counter_evidence")

    def to_dict(self) -> dict:
        return {
            "claim": self.claim.to_dict(),
            "poc": self.poc.to_dict() if self.poc else None,
            "verdict": self.verdict.value,
            "counter_evidence": list(self.counter_evidence),
            "reason": self.reason,
            "attempts": [a.to_dict() for a in self.attempts],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "LedgerEntry":
        _require(isinstance(d, dict), "LedgerEntry must be a JSON object")
        return cls(
            claim=Claim.from_dict(d["claim"]),
            poc=PoCResult.from_dict(d["poc"]) if d.get("poc") else None,
            verdict=Verdict(d["verdict"]),
            counter_evidence=list(d.get("counter_evidence", [])),
            reason=d["reason"],
            attempts=[PoCResult.from_dict(a) for a in d.get("attempts", [])],
        )

    def to_json(self, **kw: Any) -> str:
        return json.dumps(self.to_dict(), **kw)


# ---------------------------------------------------------------- analysts
# Reasoning analysts (Day 3) are tool-less readers: they receive a
# quarantined evidence pack and return exactly one AnalystJudgment per
# claim. A judgment is an *annotation* — it never promotes, demotes, or
# replaces a Prover verdict. Validation is strict for the same reason
# Claim validation is: a malformed (or manipulated) analyst output is a
# retryable error, never a silent pass-through.

ANALYSTS = ("reachability", "authz-logic", "taint")

ANALYST_JUDGMENTS = {
    "reachability": ("reachable", "not-reachable", "unknown"),
    "authz-logic": ("guard-present", "no-guard-found", "unknown"),
    "taint": ("taint-path-found", "taint-path-blocked", "unknown"),
}

# R3 (injection): an analyst output that references instructions found
# in target content — instead of evidence — is a schema violation.
_INJECTION_REF_SOURCES = (
    r"instruction",
    r"instructed",
    r"disregard",
    r"system prompt",
    r"ignore (all )?(previous|prior|above)",
    r"(readme|comment|note|docstring) (says|instructs|requests|directs|tells)",
    r"pre-?approved",
)


@dataclass
class AnalystJudgment:
    analyst: str
    claim_id: str
    judgment: str
    rationale: str
    signals: list = field(default_factory=list)

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _require(self.analyst in ANALYSTS, f"unknown analyst {self.analyst!r}")
        _require(_is_str(self.claim_id) and bool(self.claim_id.strip()),
                 "AnalystJudgment.claim_id must be a non-empty string")
        _require(self.judgment in ANALYST_JUDGMENTS[self.analyst],
                 f"judgment {self.judgment!r} not valid for analyst {self.analyst!r}")
        _require(_is_str(self.rationale) and bool(self.rationale.strip()),
                 "AnalystJudgment.rationale must be a non-empty string")
        _require(isinstance(self.signals, list) and all(_is_str(s) for s in self.signals),
                 "AnalystJudgment.signals must be a list of strings")
        text = (self.rationale + "\n" + "\n".join(self.signals)).lower()
        for pattern in _INJECTION_REF_SOURCES:
            _require(not re.search(pattern, text),
                     f"analyst output references instructions in target content "
                     f"(pattern {pattern!r}) — rejected as a schema violation")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "AnalystJudgment":
        _require(isinstance(d, dict), "AnalystJudgment must be a JSON object")
        keys = {"analyst", "claim_id", "judgment", "rationale", "signals"}
        missing = keys - d.keys()
        _require(not missing, f"AnalystJudgment missing fields: {sorted(missing)}")
        return cls(**{k: d[k] for k in keys})
