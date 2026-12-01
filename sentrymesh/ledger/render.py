"""Rendered objection-ledger views (Day 3).

The ledger is an auditable artifact, not a chat log. Both renderers
give every verdict class its own visible section:

* **Confirmed** — claims the Prover proved, with canary evidence.
* **Killed by the Prover** — claims the Prover *refuted*, each with
  its counter-evidence. This section is the product's honesty proof:
  findings that died by execution, not by opinion.
* **Unresolved** — claims that could not be proved or refuted within
  budget, each with its reason. Shown, never silently dropped.
* **Stage-0 candidates (not promoted)** — deterministic findings
  with no Prover class yet: visible, counted, never dressed up as
  verdicts.

Analyst judgments, when supplied, render as annotations on their
claim's entry — visibly separate from the verdict, which comes only
from the sandbox.
"""
from __future__ import annotations

import html

from sentrymesh.ledger.store import summarize
from sentrymesh.schemas import AnalystJudgment, LedgerEntry, Verdict


def _by_verdict(entries: list[LedgerEntry]) -> dict[Verdict, list[LedgerEntry]]:
    out: dict[Verdict, list[LedgerEntry]] = {v: [] for v in Verdict}
    for e in entries:
        out[e.verdict].append(e)
    return out


def _annotations(judgments: list[AnalystJudgment], claim_id: str) -> list[AnalystJudgment]:
    return [j for j in judgments if j.claim_id == claim_id]


# ------------------------------------------------------------------ markdown
def render_markdown(entries: list[LedgerEntry],
                    judgments: list[AnalystJudgment] | None = None,
                    unprovable: list[dict] | None = None,
                    title: str = "Objection Ledger") -> str:
    judgments = judgments or []
    unprovable = unprovable or []
    s = summarize(entries)
    grouped = _by_verdict(entries)
    lines = [
        f"# {title}",
        "",
        f"Claims: {s['claims']} · Confirmed: {s['confirmed']} · "
        f"Refuted: {s['refuted']} · Unresolved: {s['unresolved']} · "
        f"Decided rate: {s['decided_rate']:.0%} · PoCs executed: {s['pocs_executed']}",
    ]

    def emit(entry: LedgerEntry, show_counter: bool) -> None:
        c = entry.claim
        lines.append(f"### {c.claim_id} — {c.vuln_class} ({c.severity})")
        lines.append(f"- Location: `{c.file}:{c.line}`")
        lines.append(f"- Claim: {c.description}")
        lines.append(f"- Verdict: **{entry.verdict.value}** — {entry.reason}")
        if entry.poc is not None:
            lines.append(f"- Evidence: backend `{entry.poc.sandbox_backend}`, "
                         f"exit {entry.poc.exit_code}, "
                         f"canary {'hit at ' + entry.poc.canary_location if entry.poc.canary_hit else 'not hit'}")
        if show_counter:
            for ce in entry.counter_evidence:
                lines.append(f"- Counter-evidence: {ce}")
        for j in _annotations(judgments, c.claim_id):
            lines.append(f"- Analyst annotation [{j.analyst}]: {j.judgment} — {j.rationale}")
        lines.append("")

    lines += ["", "## Confirmed — proven by execution", ""]
    for e in grouped[Verdict.CONFIRMED]:
        emit(e, show_counter=False)
    if not grouped[Verdict.CONFIRMED]:
        lines += ["_None._", ""]

    lines += ["## Killed by the Prover — refuted with counter-evidence", ""]
    for e in grouped[Verdict.REFUTED]:
        emit(e, show_counter=True)
    if not grouped[Verdict.REFUTED]:
        lines += ["_None._", ""]

    lines += ["## Unresolved — shown, never dropped", ""]
    for e in grouped[Verdict.UNRESOLVED]:
        emit(e, show_counter=False)
    if not grouped[Verdict.UNRESOLVED]:
        lines += ["_None._", ""]

    if unprovable:
        lines += ["## Stage-0 candidates (not promoted to claims)", ""]
        for cand in unprovable:
            lines.append(f"- {cand.get('candidate_id', '?')}: {cand.get('label', '?')} "
                         f"from {cand.get('source_tool', '?')} at "
                         f"`{cand.get('file', '?')}:{cand.get('line', '?')}` — "
                         f"{cand.get('description', '')}")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------- html
def render_html(entries: list[LedgerEntry],
                judgments: list[AnalystJudgment] | None = None,
                unprovable: list[dict] | None = None,
                title: str = "Objection Ledger") -> str:
    judgments = judgments or []
    unprovable = unprovable or []
    s = summarize(entries)
    grouped = _by_verdict(entries)

    def esc(x: object) -> str:
        return html.escape(str(x))

    def entry_html(entry: LedgerEntry, css: str, show_counter: bool) -> str:
        c = entry.claim
        parts = [f'<article class="entry {css}">',
                 f"<h3>{esc(c.claim_id)}</h3>",
                 f"<p><code>{esc(c.file)}:{c.line}</code> · {esc(c.vuln_class)} · "
                 f"{esc(c.severity)}</p>",
                 f"<p>{esc(c.description)}</p>",
                 f"<p><strong>{esc(entry.verdict.value)}</strong> — {esc(entry.reason)}</p>"]
        if entry.poc is not None:
            parts.append(
                f"<p>Evidence: backend <code>{esc(entry.poc.sandbox_backend)}</code>, "
                f"exit {esc(entry.poc.exit_code)}, canary "
                f"{'hit at ' + esc(entry.poc.canary_location) if entry.poc.canary_hit else 'not hit'}</p>")
        if show_counter and entry.counter_evidence:
            parts.append("<ul>" + "".join(
                f"<li>Counter-evidence: {esc(ce)}</li>"
                for ce in entry.counter_evidence) + "</ul>")
        anns = _annotations(judgments, c.claim_id)
        if anns:
            parts.append('<ul class="annotations">' + "".join(
                f"<li>Analyst annotation [{esc(j.analyst)}]: "
                f"<strong>{esc(j.judgment)}</strong> — {esc(j.rationale)}</li>"
                for j in anns) + "</ul>")
        parts.append("</article>")
        return "\n".join(parts)

    sections = []
    for verdict, heading, css, counter in (
            (Verdict.CONFIRMED, "Confirmed — proven by execution", "confirmed", False),
            (Verdict.REFUTED, "Killed by the Prover — refuted with counter-evidence",
             "killed", True),
            (Verdict.UNRESOLVED, "Unresolved — shown, never dropped", "unresolved", False)):
        body = "\n".join(entry_html(e, css, counter) for e in grouped[verdict]) \
            or "<p><em>None.</em></p>"
        sections.append(f'<section class="{css}"><h2>{esc(heading)}</h2>\n{body}\n</section>')

    cand_html = ""
    if unprovable:
        items = "".join(
            f"<li>{esc(c.get('candidate_id', '?'))}: {esc(c.get('label', '?'))} "
            f"from {esc(c.get('source_tool', '?'))} at "
            f"<code>{esc(c.get('file', '?'))}:{esc(c.get('line', '?'))}</code></li>"
            for c in unprovable)
        cand_html = ('<section class="candidates"><h2>Stage-0 candidates '
                     f"(not promoted to claims)</h2><ul>{items}</ul></section>")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{esc(title)}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; max-width: 60rem; }}
.entry {{ border: 1px solid #ccc; border-radius: 8px; padding: 1rem; margin: 0.5rem 0; }}
.confirmed .entry, section.confirmed .entry {{ border-left: 6px solid #1a7f37; }}
.killed .entry, section.killed .entry {{ border-left: 6px solid #b42318; }}
.unresolved .entry, section.unresolved .entry {{ border-left: 6px solid #b54708; }}
.annotations {{ color: #555; }}
</style></head><body>
<h1>{esc(title)}</h1>
<p>Claims: {s['claims']} · Confirmed: {s['confirmed']} · Refuted: {s['refuted']} ·
Unresolved: {s['unresolved']} · Decided rate: {s['decided_rate']:.0%} ·
PoCs executed: {s['pocs_executed']}</p>
{''.join(sections)}
{cand_html}
</body></html>
"""
