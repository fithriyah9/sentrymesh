"""DAG trace UI v1 (Day 4): a static, self-contained HTML page.

Day 1's trace was a bare event table. v1 renders the actual graph —
Intake -> Stage 0 -> Analysts -> Prover -> Ledger -> Tournament ->
Outputs — with the run's measured totals inside each node, the
**kill counter** (findings refuted by evidence) up top, and one
claim's full journey traced stage by stage from the run's own data:
candidate -> claim -> analyst annotations -> sandbox verdict ->
ledger section -> Blue patch -> Red retries -> gate -> PR draft.

Static on purpose: no JavaScript, no external assets, renders
identically offline and in a screenshot. The live-streaming version
is a transport upgrade, not a data upgrade — everything on this page
already comes from the run's event stream and result documents.
"""
from __future__ import annotations

import html
import json
from pathlib import Path


def esc(x: object) -> str:
    return html.escape(str(x))


_STAGE_W = 138
_STAGE_H = 64
_GAP = 14


def _dag_svg(stages: list[tuple[str, str]]) -> str:
    width = len(stages) * _STAGE_W + (len(stages) - 1) * _GAP + 4
    boxes = []
    for i, (name, stat) in enumerate(stages):
        x = 2 + i * (_STAGE_W + _GAP)
        boxes.append(
            f'<g><rect x="{x}" y="8" width="{_STAGE_W}" height="{_STAGE_H}" rx="8" '
            f'class="node"/><text x="{x + _STAGE_W // 2}" y="34" class="nname" '
            f'text-anchor="middle">{esc(name)}</text>'
            f'<text x="{x + _STAGE_W // 2}" y="56" class="nstat" '
            f'text-anchor="middle">{esc(stat)}</text></g>')
        if i + 1 < len(stages):
            ax = x + _STAGE_W
            boxes.append(
                f'<line x1="{ax + 1}" y1="40" x2="{ax + _GAP - 4}" y2="40" class="edge"/>'
                f'<polygon points="{ax + _GAP - 4},36 {ax + _GAP + 1},40 {ax + _GAP - 4},44" class="edge"/>')
    return (f'<svg width="{width}" height="84" role="img" aria-label="pipeline graph">'
            + "".join(boxes) + "</svg>")


def _find_claim(doc: dict, focus_claim_id: str | None):
    """Locate (target_result, claim_row) for the focus claim: the named
    claim, else the first confirmed claim that entered the tournament."""
    fallback = None
    for t in doc.get("targets", []):
        for row in t.get("claims", []):
            if focus_claim_id and row["claim_id"] == focus_claim_id:
                return t, row
            if fallback is None and row["verdict"] == "confirmed-with-evidence" \
                    and t.get("tournament"):
                fallback = (t, row)
            if fallback is None and row["verdict"] == "confirmed-with-evidence":
                fallback = (t, row)
    return fallback if fallback else (None, None)


def _journey_html(doc: dict, focus_claim_id: str | None) -> str:
    target, row = _find_claim(doc, focus_claim_id)
    if row is None:
        return "<p><em>No claims in this run to trace.</em></p>"
    cid = row["claim_id"]
    cand = next((c for c in target.get("candidates", [])
                 if c["label"] == row["vuln_class"] and c["file"] == row["file"]
                 and c["line"] == row["line"]), None)
    anns = row.get("analyst_judgments", {})
    result = next((r for r in target.get("tournament", []) if r["claim_id"] == cid), None)
    steps = []
    steps.append(("Intake", f"snapshot of {target['target']} "
                            f"({target['intake']['scope']['file_count']} files, full-tree scope)"))
    if cand:
        steps.append(("Stage 0", f"{cand['source_tool']} rule {cand['rule_id']} flagged "
                                 f"{cand['label']} at {cand['file']}:{cand['line']} — a "
                                 "candidate, not a verdict"))
    steps.append(("Claim", f"{cid} — {row['vuln_class']} ({row['file']}:{row['line']}) "
                           "promoted to the Prover"))
    if anns:
        steps.append(("Analysts", " · ".join(f"{k}: {v}" for k, v in anns.items())
                      + " (annotations — the verdict does not come from these)"))
    steps.append(("Prover", f"verdict {row['verdict']} — {row['reason']}"))
    section = {"confirmed-with-evidence": "Confirmed",
               "refuted-with-evidence": "Killed by the Prover",
               "unresolved": "Unresolved"}[row["verdict"]]
    steps.append(("Ledger", f"filed under “{section}” in {target['target']}'s objection ledger"))
    if result is not None:
        for a in result["attempts"]:
            hits = [x["variant_id"] for x in a["red_attempts"] if x["canary_hit"]]
            steps.append((
                f"Tournament rev {a['revision']}",
                f"Blue strategy {a['strategy']}; original PoC held: "
                f"{a['original_poc_held']}; Red breaks: {', '.join(hits) if hits else 'none'}; "
                f"functional: {a['functional_ok']}; tests: {a['tests_status']}; "
                f"gate: {'GRADUATED' if a['graduated'] else 'rejected — ' + '; '.join(a['gate_failures'])}"))
        if result["graduated"]:
            steps.append(("Outputs", f"fix PR drafted on branch "
                                     f"sentrymesh/fix-{cid} (local artifact, not pushed)"))
    items = "".join(f"<li><strong>{esc(name)}</strong> — {esc(text)}</li>"
                    for name, text in steps)
    return f"<ol class='journey'>{items}</ol>"


def render_dag_html(doc: dict, out_path: Path, focus_claim_id: str | None = None) -> Path:
    t = doc.get("totals", {})
    stages = [
        ("Intake", f"{len(doc.get('targets', []))} target(s)"),
        ("Stage 0", f"{t.get('candidates', 0)} candidates"),
        ("Analysts", f"{t.get('analyst_judgments', 0)} judgments"),
        ("Prover", f"{t.get('claims', 0)} claims judged"),
        ("Ledger", f"{t.get('confirmed', 0)} confirmed · {t.get('unresolved', 0)} unresolved"),
        ("Tournament", f"{t.get('patches_graduated', 0)} patch(es) held"),
        ("Outputs", "SARIF · PR drafts"),
    ]
    events = doc.get("events", [])
    _target, row = _find_claim(doc, focus_claim_id)
    ev_rows = "".join(
        f"<tr><td>{esc(e.get('kind', ''))}</td><td><code>"
        f"{esc(json.dumps({k: v for k, v in e.items() if k not in ('kind',)}, default=str)[:400])}"
        f"</code></td></tr>" for e in events)
    doc_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>SentryMesh DAG trace — {esc(doc.get('job_id', ''))}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; max-width: 76rem; color: #111; }}
.node {{ fill: #f4f8ff; stroke: #34558b; stroke-width: 1.5; }}
.nname {{ font: 600 13px system-ui; fill: #123; }}
.nstat {{ font: 11px system-ui; fill: #456; }}
.edge {{ stroke: #34558b; fill: #34558b; stroke-width: 1.5; }}
.kill {{ display: inline-block; border: 2px solid #b42318; color: #b42318; border-radius: 10px;
         padding: 0.6rem 1rem; font-size: 1.3rem; font-weight: 700; margin: 0.5rem 0; }}
.journey li {{ margin: 0.35rem 0; }}
table {{ border-collapse: collapse; width: 100%; }}
td {{ border: 1px solid #ccc; padding: 4px 8px; vertical-align: top; font-size: 0.85rem; }}
code {{ white-space: pre-wrap; word-break: break-word; }}
</style></head><body>
<h1>SentryMesh — DAG trace</h1>
<p>job <code>{esc(doc.get('job_id', ''))}</code> · {esc(doc.get('timestamp_utc', ''))} ·
wall {esc(doc.get('wall_time_s', ''))}s · static render of the run's own records (no live data)</p>
{_dag_svg(stages)}
<div>
  <span class="kill">Kill counter: {t.get('refuted', 0)} finding(s) killed by the Prover</span>
</div>
<p>Confirmed: <strong>{t.get('confirmed', 0)}</strong> · Refuted: <strong>{t.get('refuted', 0)}</strong> ·
Unresolved: <strong>{t.get('unresolved', 0)}</strong> · Decided rate:
<strong>{t.get('decided_rate', 0):.0%}</strong> · Patches graduated:
<strong>{t.get('patches_graduated', 0)}/{t.get('claims_tournamented', 0)}</strong> ·
Red variants run: <strong>{t.get('red_attempts_total', 0)}</strong> ·
Variants that broke a first patch: <strong>{t.get('red_breaks_first_patch', 0)}</strong></p>
<h2>One claim, end to end{f" — {esc(row['claim_id'])}" if row else ""}</h2>
{_journey_html(doc, focus_claim_id)}
<h2>Event stream ({len(events)} events)</h2>
<table><tr><th>event</th><th>data</th></tr>
{ev_rows}
</table>
</body></html>
"""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc_html)
    return out_path
