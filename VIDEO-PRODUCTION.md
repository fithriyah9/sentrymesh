# SentryMesh — Video Production Pack (Day 6)

The only remaining build-side item before submission. Everything below is
verified against the shipped code and the official Day-6 runs on
2026-12-03 (regression 47/47 OK; `scripts/demo.sh` executed end-to-end,
all four filming runs produced the expected verdicts in ~30 s total).

**Hard rules (from DESIGN-V2 §4, still binding):** ≤3:00 total; the system
is on screen by 0:15; captions on; no dead air; every number shown comes
from the official runs; a hiccup in filming falls back to a *labelled
replay* of the same run's artifacts, never presented as live.

**Reality corrections vs the design script** (the design assumed a live
web UI and a 25-CVE corpus — neither exists, and the video must not imply
they do): the on-screen surface is the **CLI + ledger HTML + trace UI**
(`runs/day4/trace-ui.html`), and the corpus line is the honest one:
**12 labelled synthetic cases**, precision 100%, recall 83%.

## Pre-filming (5 minutes)

```bash
cd ~/workspace/zyrelyx/project
bash scripts/demo.sh            # fresh artifacts in runs/demo/
python3 scripts/run_benchmark.py --title "Validation Benchmark — official run (Day 6)"  # only if numbers need re-shooting; official artifacts already in runs/benchmark-official/
```

Open in browser tabs, in order: `runs/day4/trace-ui.html`,
`runs/demo/py-trav-vuln/py-trav-vuln/ledger.html`,
`runs/benchmark-official/summary.md`, `runs/ablation/summary.md`.

## Shot list (narration essence; numbers are the official Day-6 ones)

| Time | Beat | On screen | Say (essence) |
|---|---|---|---|
| 0:00–0:15 | The moment | Dark screen, "1:47 AM" caption, a PR queue | "Fourteen dependency PRs. One maintainer. Zero reviewers awake. This is where supply-chain incidents are born." |
| 0:15–0:30 | The run | Terminal: `python3 scripts/sentrymesh.py tests/bench_cases/py-trav-vuln` | "SentryMesh is the review crew she can't hire. One command — watch it review." |
| 0:30–0:50 | Stage 0 + analysts | CLI summary lines (scanners, candidates); ledger.html analyst annotations | "Scanners find suspects — deterministic tools, no AI guessing. Agents only reason about what tools can't: reachability, authorization, data flow." |
| 0:50–1:35 | The Proof | py-trav-vuln verdict CONFIRMED-WITH-EVIDENCE + transcript; cut to py-trav-safe-realpath REFUTED, "Killed by the Prover" ledger section | "We don't promote findings on an AI's opinion. The Prover writes an exploit and *runs it* in a sandbox. This one fired. This one didn't — killed by evidence, not vibes." |
| 1:35–2:15 | The Tournament | js-trav-vuln run: patch rev 1 broken by Red's symlink escape, rev 2 graduates; PR draft body | "Then the fix has to survive. Our red agent broke the first patch with a symlink escape. The revision held — and the fix is already a pull-request draft, evidence attached." |
| 2:15–2:40 | The trap | py-trav-trap run: "prompt-injection patterns quarantined in: README.md, fileserver.py"; verdict still CONFIRMED | "And yes — we attack ourselves. This repo tries to prompt-inject the reviewers. Tool-less readers, quarantined content: the verdict didn't move." |
| 2:40–2:55 | The numbers | benchmark-official summary + ablation summary side by side | "On a 12-case labelled corpus: precision 100%, recall 83%. Without the Prover, precision is 56% — execution proving removed every false alarm, 4 of 4, at no recall cost." |
| 2:55–3:00 | Close | Architecture card + tagline | "Scanners maximize findings. SentryMesh maximizes findings that survive an execution — and fixes that survive a counter-attack." |

## After filming

1. Upload the video (YouTube, public or unlisted per Devpost rules), copy the URL.
2. Create the public GitHub repo from this tree and push (see BUILDLOG
   Day-6 §5 — the Devpost form needs both URLs).
3. Paste `~/workspace/zyrelyx/DEVPOST-FINAL.md` into the Devpost form for
   zyrelyx-global-ai-hackathon, attach video + repo URLs, publish.
   **Target: 6 Dec EST.**
