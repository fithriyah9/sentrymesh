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


# ------------------------------------------------------------- tournament
# Red-vs-Blue tournament (Day 4). For every confirmed claim, Blue writes
# a patch; Red attacks the patched tree with the original PoC plus
# variant attacks; a test gate decides graduation. These objects record
# what *ran*, never what was hoped: a canary hit is a sandbox fact, a
# gate failure is a listed reason, and a target with no runnable test
# suite says so in ``tests_status`` instead of implying a pass.

TESTS_DISCLOSED_NONE = "no runnable test suite in target (disclosed)"


@dataclass
class RedAttempt:
    variant_id: str
    technique: str
    entry: str            # function the variant attacked through
    canary_hit: bool      # True = the attack reached the canary (patch broken / claim live)
    ran_clean: bool       # True = the PoC produced a result line (harness worked)
    detail: str
    sandbox_backend: str = ""

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        for name in ("variant_id", "technique", "entry", "detail", "sandbox_backend"):
            _require(_is_str(getattr(self, name)), f"RedAttempt.{name} must be a string")
        _require(bool(self.variant_id.strip()), "RedAttempt.variant_id must be non-empty")
        _require(isinstance(self.canary_hit, bool), "RedAttempt.canary_hit must be a bool")
        _require(isinstance(self.ran_clean, bool), "RedAttempt.ran_clean must be a bool")
        # A hit can only be claimed by a PoC that actually ran.
        _require(not self.canary_hit or self.ran_clean,
                 "RedAttempt.canary_hit requires a cleanly executed PoC")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "RedAttempt":
        _require(isinstance(d, dict), "RedAttempt must be a JSON object")
        return cls(**d)


@dataclass
class PatchAttempt:
    claim_id: str
    revision: int                      # 1 = Blue's first patch, 2 = revised patch
    strategy: str
    patched_file: str
    diff: str                          # unified diff, original -> patched
    rationale: str
    original_poc_held: Optional[bool]  # True = original PoC no longer confirms on the patched tree
    red_attempts: list = field(default_factory=list)
    functional_ok: Optional[bool] = None   # benign behaviour probes on the patched tree
    functional_detail: str = ""
    tests_status: str = ""
    graduated: bool = False
    gate_failures: list = field(default_factory=list)

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        for name in ("claim_id", "strategy", "patched_file", "diff", "rationale",
                     "functional_detail", "tests_status"):
            _require(_is_str(getattr(self, name)), f"PatchAttempt.{name} must be a string")
        _require(isinstance(self.revision, int) and self.revision >= 1,
                 "PatchAttempt.revision must be a positive int")
        _require(bool(self.diff.strip()), "PatchAttempt.diff must be non-empty")
        _require(all(isinstance(a, RedAttempt) for a in self.red_attempts),
                 "PatchAttempt.red_attempts must be RedAttempts")
        _require(isinstance(self.gate_failures, list) and all(_is_str(x) for x in self.gate_failures),
                 "PatchAttempt.gate_failures must be a list of strings")
        # Graduation is a conclusion, not a wish: it must be earned in the fields.
        if self.graduated:
            _require(self.original_poc_held is True,
                     "a graduated patch must have held against the original PoC")
            _require(not any(a.canary_hit for a in self.red_attempts),
                     "a graduated patch must have no Red canary hits")
            _require(self.functional_ok is True,
                     "a graduated patch must pass the functional probes")
            _require(not self.gate_failures,
                     "a graduated patch must have no gate failures")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["red_attempts"] = [a.to_dict() for a in self.red_attempts]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "PatchAttempt":
        _require(isinstance(d, dict), "PatchAttempt must be a JSON object")
        d = dict(d)
        d["red_attempts"] = [RedAttempt.from_dict(a) for a in d.get("red_attempts", [])]
        return cls(**d)


@dataclass
class TournamentResult:
    claim_id: str
    target: str
    attempts: list = field(default_factory=list)           # PatchAttempt, in revision order
    baseline_attempts: list = field(default_factory=list)  # RedAttempt vs the ORIGINAL tree
    graduated: bool = False
    graduated_revision: int = 0                            # 0 = no revision graduated

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _require(_is_str(self.claim_id) and bool(self.claim_id.strip()),
                 "TournamentResult.claim_id must be a non-empty string")
        _require(all(isinstance(a, PatchAttempt) for a in self.attempts),
                 "TournamentResult.attempts must be PatchAttempts")
        _require(all(isinstance(a, RedAttempt) for a in self.baseline_attempts),
                 "TournamentResult.baseline_attempts must be RedAttempts")
        if self.graduated:
            _require(self.graduated_revision >= 1 and
                     any(a.graduated and a.revision == self.graduated_revision for a in self.attempts),
                     "graduated requires a graduated PatchAttempt at graduated_revision")
        else:
            _require(self.graduated_revision == 0,
                     "graduated_revision must be 0 when nothing graduated")

    @property
    def breaking_variants(self) -> list[str]:
        """Variant ids that reached the canary on at least one patch revision."""
        return sorted({a.variant_id for p in self.attempts for a in p.red_attempts if a.canary_hit})

    def to_dict(self) -> dict:
        return {
            "claim_id": self.claim_id,
            "target": self.target,
            "attempts": [a.to_dict() for a in self.attempts],
            "baseline_attempts": [a.to_dict() for a in self.baseline_attempts],
            "graduated": self.graduated,
            "graduated_revision": self.graduated_revision,
            "breaking_variants": self.breaking_variants,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TournamentResult":
        _require(isinstance(d, dict), "TournamentResult must be a JSON object")
        return cls(
            claim_id=d["claim_id"],
            target=d["target"],
            attempts=[PatchAttempt.from_dict(a) for a in d.get("attempts", [])],
            baseline_attempts=[RedAttempt.from_dict(a) for a in d.get("baseline_attempts", [])],
            graduated=bool(d.get("graduated", False)),
            graduated_revision=int(d.get("graduated_revision", 0)),
        )
