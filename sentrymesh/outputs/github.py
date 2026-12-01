"""GitHub outputs as local artifacts (Day 4).

The production shape is a GitHub App that opens the fix PR itself.
Day 4 builds everything up to — but not including — the push: for
every graduated patch, a complete PR draft is written to disk
(``pr-draft.json`` + ``pr-body.md`` + ``fix.patch``), and for every
target a ledger-summary PR comment (``pr-comment.md``). Nothing here
touches the network or a real remote; the artifacts are byte-for-byte
what the App would submit, so the push step stays a transport detail.

The PR body carries the full objection-ledger entry, as designed:
claim, proof, patch rationale, Red-retry results, and exactly what
the test gate ran — including the disclosure when a target has no
runnable test suite.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from sentrymesh.schemas import LedgerEntry, PatchAttempt, TournamentResult


def branch_name_for(claim_id: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", claim_id.lower()).strip("-")
    return f"sentrymesh/fix-{slug}"[:120]


def pr_title(entry: LedgerEntry) -> str:
    c = entry.claim
    return f"fix: {c.vuln_class} in {c.file}:{c.line} (proven by execution)"


def _red_table(attempt: PatchAttempt, baseline: list) -> list[str]:
    base_hits = {a.variant_id: a.canary_hit for a in baseline}
    lines = [
        "| Red variant | Technique | Fires on original | On this patch |",
        "|---|---|---|---|",
    ]
    for a in attempt.red_attempts:
        base = base_hits.get(a.variant_id)
        base_txt = "yes" if base else ("no" if base is False else "—")
        patch_txt = "**YES — broke the patch**" if a.canary_hit else "no"
        lines.append(f"| {a.variant_id} | {a.technique} | {base_txt} | {patch_txt} |")
    return lines


def render_pr_body(entry: LedgerEntry, result: TournamentResult) -> str:
    c = entry.claim
    attempt = next(a for a in result.attempts if a.revision == result.graduated_revision)
    lines = [
        f"## SentryMesh fix — {c.vuln_class} at `{c.file}:{c.line}`",
        "",
        "This pull request was produced by SentryMesh's red-vs-blue tournament. "
        "The finding below was not promoted on a scanner's or a model's say-so: "
        "it was **proven by executing an exploit in a sandbox**, and this patch "
        "graduated only after surviving a counter-attack.",
        "",
        "### The claim",
        "",
        f"- **Claim:** {c.description}",
        f"- **Location:** `{c.file}:{c.line}` (severity: {c.severity})",
        f"- **Prover verdict:** {entry.verdict.value}",
        f"- **Proof:** {entry.reason}",
    ]
    if entry.poc is not None:
        lines.append(f"- **Evidence:** sandbox backend `{entry.poc.sandbox_backend}`, "
                     f"exit {entry.poc.exit_code}, canary hit at {entry.poc.canary_location}")
    lines += [
        "",
        "### The fix",
        "",
        f"- **Strategy:** {attempt.strategy} (patch revision {attempt.revision})",
        f"- **Rationale:** {attempt.rationale}",
        "",
        "```diff",
        attempt.diff.rstrip(),
        "```",
        "",
        "### Counter-attack (Red) and gate",
        "",
        f"- Original PoC against the patched tree: "
        f"{'no longer triggers (refuted)' if attempt.original_poc_held else 'SEE GATE FAILURES'}",
        f"- Functional probes (benign behaviour on the patched tree): "
        f"{'pass' if attempt.functional_ok else 'FAIL'} — {attempt.functional_detail}",
        f"- Repo test gate: {attempt.tests_status}",
        "",
    ]
    lines += _red_table(attempt, result.baseline_attempts)
    lines += [
        "",
        "_Generated locally by SentryMesh (Day-4 build). Sandbox backend and "
        "test status are reported exactly as measured; nothing in this body "
        "was written by the target repository's content._",
    ]
    return "\n".join(lines) + "\n"


def write_pr_draft(out_dir: Path, entry: LedgerEntry, result: TournamentResult) -> dict:
    """Write pr-draft.json + pr-body.md + fix.patch for a graduated patch."""
    if not result.graduated:
        raise ValueError("PR drafts are only written for graduated patches")
    attempt = next(a for a in result.attempts if a.revision == result.graduated_revision)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    body = render_pr_body(entry, result)
    (out_dir / "pr-body.md").write_text(body)
    (out_dir / "fix.patch").write_text(attempt.diff)
    draft = {
        "status": "local-draft-not-pushed",
        "base_branch": "main (assumed — set at push time)",
        "head_branch": branch_name_for(entry.claim.claim_id),
        "title": pr_title(entry),
        "claim_id": entry.claim.claim_id,
        "target": result.target,
        "files_changed": [entry.claim.file],
        "patch_revision": attempt.revision,
        "strategy": attempt.strategy,
        "tests_status": attempt.tests_status,
        "body_file": "pr-body.md",
        "patch_file": "fix.patch",
    }
    (out_dir / "pr-draft.json").write_text(json.dumps(draft, indent=2) + "\n")
    return draft


def render_pr_comment(target_name: str, entries: list[LedgerEntry],
                      results: list[TournamentResult]) -> str:
    """The ledger-summary comment SentryMesh would post on the target PR."""
    by_claim = {r.claim_id: r for r in results}
    confirmed = [e for e in entries if e.verdict.value == "confirmed-with-evidence"]
    refuted = [e for e in entries if e.verdict.value == "refuted-with-evidence"]
    unresolved = [e for e in entries if e.verdict.value == "unresolved"]
    lines = [
        f"## SentryMesh review — {target_name}",
        "",
        f"Claims judged by execution: **{len(entries)}** · "
        f"confirmed **{len(confirmed)}** · killed by the Prover **{len(refuted)}** · "
        f"unresolved **{len(unresolved)}**",
        "",
    ]
    if confirmed:
        lines += ["### Confirmed — and what happened to the fix", ""]
        for e in confirmed:
            r = by_claim.get(e.claim.claim_id)
            if r is None:
                status = "no tournament result recorded"
            elif r.graduated:
                status = (f"patch graduated at revision {r.graduated_revision} "
                          f"— fix PR drafted (`{branch_name_for(e.claim.claim_id)}`)")
            else:
                status = "patch attempted — did not hold (see ledger)"
            lines.append(f"- `{e.claim.file}:{e.claim.line}` {e.claim.vuln_class} — {status}")
        lines.append("")
    if refuted:
        lines += ["### Killed by the Prover", ""]
        for e in refuted:
            lines.append(f"- `{e.claim.file}:{e.claim.line}` {e.claim.vuln_class} — "
                         f"refuted with evidence (see the objection ledger)")
        lines.append("")
    if unresolved:
        lines += ["### Unresolved — shown, never dropped", ""]
        for e in unresolved:
            lines.append(f"- `{e.claim.file}:{e.claim.line}` {e.claim.vuln_class} — {e.reason}")
        lines.append("")
    lines.append("_Every verdict above rests on a sandbox execution transcript "
                 "in the objection ledger — not on a model's opinion._")
    return "\n".join(lines) + "\n"
