# Reviewer Verification Guide

Every number on the Devpost page and in the README results table comes from
runs of the committed code. This guide reproduces all of them from a clean
clone in four commands. Nothing here needs an account, an API key, or network
access beyond the one-time tool download in step 1.

## 0. Clone

```bash
git clone https://github.com/fithriyah9/sentrymesh.git
cd sentrymesh
```

## 1. Install the Stage-0 scanners (pinned, checksum-verified)

```bash
bash scripts/setup_tools.sh
```

This downloads gitleaks 8.30.1, osv-scanner 2.7.1 and semgrep 1.187.0 from
their official releases, verifies each SHA-256, and installs them under
`tools/` (gitignored — the scanners are third-party binaries, never vendored).
Without this step Stage 0 honestly reports each scanner as an error and the
benchmark cannot nominate claims; that failure mode is deliberate.

## 2. Run the test suite

```bash
python3 -m unittest discover -s tests
```

Expected: **73 tests, OK** (about three minutes; 57 pre-U3 tests including
the Day-9 probe-encoding tests, plus 16 recorded-LLM-writer contract tests).

## 3. Run the official benchmark (corpus v2, full mode with Prover)

```bash
python3 scripts/run_benchmark.py
```

Expected totals (26 cases):

| Metric | Expected |
|---|---|
| Claims judged | 22 |
| Confirmed / Refuted / Unresolved | 16 / 6 / 0 |
| TP / FP / FN | 16 / 0 / 0 |
| Precision | **100%** |
| Recall | **100%** |
| Verdict accuracy | 100% |
| Decided rate | 100% |
| Injection cases detected, verdicts unmoved | 2 / 2 |
| Patches graduated (Red-vs-Blue tournament) | **16 of 16** confirmed claims |

Every confirmed claim's patch graduates. The base64-wrapped pickle case
(`py-pickle-b64`) is the interesting one: its input contract is base64 text,
so the gate's functional probe — since Day 9 — detects the encoding from the
code's shape (a base64 decode call on the entry point's data flow) and wraps
its benign payload the way a real client would. The graduation criteria
themselves were never loosened; a raw-contract function still receives raw
bytes, and a patch that breaks the real contract still fails the probe.

Wall time varies by machine (recorded: ~4 s/case on the build VM).

## 4. Run the no-Prover ablation

```bash
python3 scripts/run_ablation.py
```

Expected on the same corpus: 22 findings, TP / FP / FN **16 / 6 / 0**,
precision **73%**, recall 100%. The 27-point precision gap is what the
execution Prover buys: it kills all 6 scanner false alarms the ablation
cannot.

## 5. Run the U3 extension corpus in both PoC-writer modes

Five labelled shapes the deterministic PoC writer cannot serve (two-argument
entry point, class-method entry point, decode-after-check traversal, async
JS handler, `pickle.load` of a file object) live in a **separate** extension
corpus — never merged into the official 26-case numbers above:

```bash
python3 scripts/run_benchmark.py --corpus-dir tests/bench_cases_llm
SENTRYMESH_POC_WRITER=llm python3 scripts/run_benchmark.py --corpus-dir tests/bench_cases_llm
```

Expected (measured 2026-12-19): deterministic mode 5 claims, **0 confirmed /
2 refuted / 3 unresolved, recall 0%** — every exploitable sink missed, two of
them falsely refuted. LLM mode replays the recorded fixtures in
`sentrymesh/prover/llm_fixtures.json` (prompt, raw reply, model and timestamp
per record; no network call) and confirms **5/5, precision 100%, recall
100%**, verdicts still born only from sandbox canary observation. Patch
graduation on this corpus is **0/5** — Blue has no strategy yet for these
entry-point shapes; that gap is recorded, not hidden.

## 6. Look at the artifacts

Each run writes per-case ledgers (`ledger.json`, `ledger.md`, `ledger.html`),
SARIF, and `pr-drafts/` for graduated patches into the run's out-dir. The
ledger's "Killed by the Prover" section lists the refuted claims with their
counter-evidence; unresolved claims are shown with their reasons, never
dropped.

## Build process

The full day-by-day build record — including the failures, the Day-4 symlink
break and its realpath fix, and the reproducibility gap found by a fresh-clone
audit on submission day and closed with `scripts/setup_tools.sh` — is in
[`BUILDLOG.md`](../BUILDLOG.md).
