"""Stage-0 scanner runners (Day 2).

Each runner executes one deterministic tool against the intake snapshot
(never the caller's original tree), parses the tool's JSON output into
``RawFinding`` records, and reports tool failure as ``error`` instead of
raising: a broken scanner is a Stage-0 fact the report must show, not a
crash. Secret *values* from gitleaks are dropped at parse time — only the
rule id, location and a fingerprint hash cross into our evidence schema.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_PATH = Path(__file__).resolve().parent / "rules.yml"
_TIMEOUT_S = 600


@dataclass
class RawFinding:
    tool: str  # "gitleaks" | "osv-scanner" | "semgrep"
    rule_id: str
    file: str  # relative to the scanned target root
    line: int  # 1-based; 1 when the tool does not report one
    message: str
    severity: str = ""
    refs: list = field(default_factory=list)  # CVE/GHSA ids (osv-scanner)
    snippet: str = ""

    def to_dict(self) -> dict:
        return {"tool": self.tool, "rule_id": self.rule_id, "file": self.file,
                "line": self.line, "message": self.message, "severity": self.severity,
                "refs": list(self.refs), "snippet": self.snippet}


@dataclass
class RawScan:
    tool: str
    findings: list = field(default_factory=list)  # list[RawFinding]
    error: Optional[str] = None
    returncode: Optional[int] = None
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return {"tool": self.tool, "findings": [f.to_dict() for f in self.findings],
                "error": self.error, "returncode": self.returncode,
                "duration_s": round(self.duration_s, 3)}


def _tool_path(*rel: str, fallback: str) -> str:
    candidate = REPO_ROOT.joinpath(*rel)
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return shutil.which(fallback) or str(candidate)


def gitleaks_bin() -> str:
    return _tool_path("tools", "bin", "gitleaks", fallback="gitleaks")


def osv_scanner_bin() -> str:
    return _tool_path("tools", "bin", "osv-scanner", fallback="osv-scanner")


def semgrep_bin() -> str:
    return _tool_path("tools", "venv", "bin", "semgrep", fallback="semgrep")


def _rel(target: Path, path: str) -> str:
    try:
        return Path(path).resolve().relative_to(Path(target).resolve()).as_posix()
    except (ValueError, OSError):
        return path


def _run(cmd: list[str], ok_codes: tuple[int, ...], env: Optional[dict] = None) -> tuple[RawScan, str, str]:
    scan = RawScan(tool=cmd[0])
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=_TIMEOUT_S, env=env)
    except subprocess.TimeoutExpired:
        scan.error = f"timeout after {_TIMEOUT_S}s"
        scan.duration_s = time.monotonic() - started
        return scan, "", ""
    except OSError as e:
        scan.error = f"could not execute {cmd[0]}: {e}"
        if f"{os.sep}tools{os.sep}" in cmd[0]:
            scan.error += " (Stage-0 tool not installed — run: bash scripts/setup_tools.sh)"
        scan.duration_s = time.monotonic() - started
        return scan, "", ""
    scan.duration_s = time.monotonic() - started
    scan.returncode = proc.returncode
    if proc.returncode not in ok_codes:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        scan.error = f"exit {proc.returncode}: {tail[-1][:300] if tail else 'no output'}"
    return scan, proc.stdout, proc.stderr


def run_gitleaks(target: Path, work_dir: Path) -> RawScan:
    target = Path(target)
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    report = work_dir / "gitleaks.json"
    if report.exists():
        report.unlink()
    cmd = [gitleaks_bin(), "dir", str(target), "--no-banner",
           "--report-format", "json", "--report-path", str(report)]
    scan, _out, _err = _run(cmd, ok_codes=(0, 1))  # 1 == leaks found
    scan.tool = "gitleaks"
    if scan.error:
        return scan
    if not report.exists():
        if scan.returncode == 0:
            return scan  # clean tree: gitleaks writes no report
        scan.error = "gitleaks exited 1 but wrote no report"
        return scan
    try:
        rows = json.loads(report.read_text())
    except (json.JSONDecodeError, OSError) as e:
        scan.error = f"unparseable gitleaks report: {e}"
        return scan
    for row in rows or []:
        scan.findings.append(RawFinding(
            tool="gitleaks",
            rule_id=str(row.get("RuleID", "unknown")),
            file=_rel(target, str(row.get("File", ""))),
            line=int(row.get("StartLine") or 1),
            message=str(row.get("Description", "hard-coded secret")),
            severity="high",
            refs=[str(row["Fingerprint"])] if row.get("Fingerprint") else [],
            snippet="",  # the secret value itself never enters our schema
        ))
    return scan


def run_osv_scanner(target: Path, work_dir: Path) -> RawScan:
    target = Path(target)
    cmd = [osv_scanner_bin(), "scan", "source", "--recursive", "--format", "json", str(target)]
    scan, out, _err = _run(cmd, ok_codes=(0, 1))  # 1 == vulnerabilities found
    scan.tool = "osv-scanner"
    if scan.error:
        return scan
    try:
        doc = json.loads(out) if out.strip() else {"results": []}
    except json.JSONDecodeError as e:
        scan.error = f"unparseable osv-scanner output: {e}"
        return scan
    for result in doc.get("results", []):
        src = (result.get("source") or {}).get("path", "")
        for pkg in result.get("packages", []):
            info = pkg.get("package") or {}
            ids: list[str] = []
            for vuln in pkg.get("vulnerabilities", []) or []:
                if vuln.get("id"):
                    ids.append(str(vuln["id"]))
                for alias in vuln.get("aliases", []) or []:
                    if alias not in ids:
                        ids.append(str(alias))
            for group in pkg.get("groups", []) or []:
                for gid in group.get("ids", []) or []:
                    if gid not in ids:
                        ids.append(str(gid))
            if not ids:
                continue
            scan.findings.append(RawFinding(
                tool="osv-scanner",
                rule_id=f"{info.get('ecosystem', '?')}:{info.get('name', '?')}@{info.get('version', '?')}",
                file=_rel(target, str(src)),
                line=1,
                message=f"known vulnerabilities in {info.get('name')} {info.get('version')}",
                severity="high",
                refs=ids,
            ))
    return scan


def run_semgrep(target: Path, work_dir: Path) -> RawScan:
    target = Path(target)
    env = dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0")
    # --no-git-ignore: a security scanner scans what is on disk. (Semgrep's
    # git-aware targeting additionally skips *untracked* files under a git
    # worktree, which is why Intake workspaces must live outside any repo —
    # see BUILDLOG Day 2.)
    cmd = [semgrep_bin(), "scan", "--config", str(RULES_PATH), "--json",
           "--metrics=off", "--quiet", "--no-git-ignore", str(target)]
    scan, out, _err = _run(cmd, ok_codes=(0,), env=env)
    scan.tool = "semgrep"
    if scan.error:
        return scan
    try:
        doc = json.loads(out) if out.strip() else {"results": []}
    except json.JSONDecodeError as e:
        scan.error = f"unparseable semgrep output: {e}"
        return scan
    for row in doc.get("results", []):
        extra = row.get("extra") or {}
        meta = extra.get("metadata") or {}
        check_id = str(row.get("check_id", "unknown"))
        scan.findings.append(RawFinding(
            tool="semgrep",
            rule_id=check_id.split(".")[-1],
            file=_rel(target, str(row.get("path", ""))),
            line=int((row.get("start") or {}).get("line") or 1),
            message=str(extra.get("message", "")),
            severity=str(meta.get("sm_severity", "")),
            refs=[str(meta["sm_class"])] if meta.get("sm_class") else [],
            snippet=str((extra.get("lines") or "")).strip()[:200],
        ))
    return scan


def run_stage0(target: Path, work_dir: Path) -> list[RawScan]:
    """Run all three scanners against the intake snapshot."""
    return [run_gitleaks(target, work_dir),
            run_osv_scanner(target, work_dir),
            run_semgrep(target, work_dir)]
