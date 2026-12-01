"""Reusable per-target pipeline (Day 5 product surface).

Days 2–4 each shipped a standalone runner script; the per-target
pipeline itself (Intake → Stage 0 → Analysts → Prover → ledger →
Red-vs-Blue tournament → SARIF / PR-draft outputs) lived inside
``scripts/run_day4.py``. Day 5 turns that pipeline into the product:
this module is the single entry point the CLI and the benchmark
harness both call, so every surface measures the *same* code path.

Implementation note (honest, not hidden): the stage sequence is the
Day-4 runner's ``run_target``, imported unchanged — Day 5 adds the
product wrapper (job naming, human summary, exit-gate semantics),
not a second divergent copy of the stages.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from sentrymesh.sandbox.manager import SandboxManager

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_day4_runner():
    """Import scripts/run_day4.py as a module (scripts/ is not a package)."""
    if "sentrymesh_day4_runner" in sys.modules:
        return sys.modules["sentrymesh_day4_runner"]
    path = _REPO_ROOT / "scripts" / "run_day4.py"
    spec = importlib.util.spec_from_file_location("sentrymesh_day4_runner", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["sentrymesh_day4_runner"] = mod
    spec.loader.exec_module(mod)
    return mod


def _looks_like_git_url(source: str) -> bool:
    return source.startswith(("https://", "http://", "git@", "ssh://")) \
        or source.endswith(".git")


def _materialize_url(url: str, work_root: Path) -> Path:
    """Clone a git URL through Intake itself and return the local
    snapshot dir, renamed after the repo so reports read well.

    (The Day-4 runner takes a Path; a URL forced through Path() loses
    its ``//`` and stops looking like a URL, so the CLI materializes
    URLs first and runs the identical pipeline over the snapshot.)
    """
    import shutil

    from sentrymesh.intake.intake import intake_target

    name = url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git") or "repo"
    fetched = intake_target(url, Path(work_root), "urlfetch")
    dest = Path(work_root) / "_sources" / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(fetched.target_dir, dest)
    return dest


def run_one_target(target: str | Path, work_root: Path, out_dir: Path,
                   sandbox: SandboxManager | None = None) -> dict:
    """Run the full pipeline over one target (local dir or git URL).

    Returns the Day-4 per-target result dict (scanners, candidates,
    claims with verdicts, tournament rows, output artifact paths),
    plus a ``human_summary`` block the CLI prints verbatim.
    Artifacts land in ``<out_dir>/<target-name>/`` exactly as the
    Day-4 runner laid them out (ledger.json/md/html, analysts.json,
    sarif.json, pr-comment.md, pr-drafts/ for graduated patches).
    """
    runner = _load_day4_runner()
    sandbox = sandbox or SandboxManager(backend="auto")
    events: list[dict] = []
    target_path = Path(target)
    if _looks_like_git_url(str(target)):
        target_path = _materialize_url(str(target), Path(work_root))
    # The Day-4 runner names jobs day4-<name>; the workspace only needs
    # to be unique per target, and intake_target() wipes/recreates it.
    result = runner.run_target(target_path, Path(work_root), Path(out_dir),
                               sandbox, events)
    result["events"] = events
    result["human_summary"] = human_summary(result)
    return result


def human_summary(result: dict) -> dict:
    """Compact, human-first view of one target's run."""
    s = result["summary"]
    tournament = result.get("tournament", [])
    return {
        "target": result["target"],
        "scanners": result["scanner_counts"],
        "scanner_errors": result.get("scanner_errors", {}),
        "candidates_total": result["candidate_counts"]["total"],
        "candidates_provable": result["candidate_counts"]["provable"],
        "candidates_stage0_only": result["candidate_counts"]["unprovable"],
        "claims": s["claims"],
        "confirmed": s["confirmed"],
        "refuted": s["refuted"],
        "unresolved": s["unresolved"],
        "decided_rate": s["decided_rate"],
        "patches_graduated": sum(1 for r in tournament if r["graduated"]),
        "patches_rejected": sum(1 for r in tournament if not r["graduated"]),
        "injection_files": sorted(result.get("injection_by_file", {}).keys()),
    }


def format_summary_block(summary: dict, out_dir: Path) -> str:
    """Render the human summary as terminal text (CLI + reports)."""
    lines = [
        f"target: {summary['target']}",
        f"  Stage 0: {summary['scanners']}"
        + (f"  (errors: {summary['scanner_errors']})" if summary["scanner_errors"] else ""),
        f"  candidates: {summary['candidates_total']} "
        f"({summary['candidates_provable']} provable-class, "
        f"{summary['candidates_stage0_only']} Stage-0-only labels)",
        f"  verdicts: {summary['confirmed']} confirmed-with-evidence, "
        f"{summary['refuted']} refuted-with-evidence, "
        f"{summary['unresolved']} unresolved "
        f"(decided rate {summary['decided_rate']:.0%})",
        f"  tournament: {summary['patches_graduated']} patch(es) graduated, "
        f"{summary['patches_rejected']} rejected",
    ]
    if summary["injection_files"]:
        lines.append(f"  prompt-injection patterns quarantined in: "
                     f"{', '.join(summary['injection_files'])}")
    lines.append(f"  artifacts: {out_dir / summary['target']}/ "
                 f"(ledger.json, ledger.md, ledger.html, sarif.json, pr-comment.md"
                 + (", pr-drafts/" if summary["patches_graduated"] else "") + ")")
    return "\n".join(lines)
