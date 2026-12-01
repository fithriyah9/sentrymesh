# SentryMesh v2

**Scanners maximize findings. SentryMesh maximizes findings that survive an execution — and fixes that survive a counter-attack.**

SentryMesh is an adversarial multi-agent security review pipeline for pull requests:

1. **Find (Stage 0 — deterministic tools):** `osv-scanner`, `gitleaks`, `semgrep`, and `tree-sitter` reachability surface candidate findings. No LLM scans code.
2. **Reason (LLM analysts — Days 2–3):** Tool-less reader agents evaluate reachability, authorization/logic boundaries, and taint over quarantined code slices.
3. **Prove (Exploit-Prover + Sandbox — Day 1):** Serious claims are tested by generating a proof-of-concept with a seeded out-of-tree canary token and executing it inside an isolated sandbox. Every claim receives an auditable verdict:
   - `confirmed-with-evidence` — canary observed in execution outputs.
   - `refuted-with-evidence` — target demonstrably exercised while a reachable canary was never reached (counter-evidence recorded).
   - `unresolved` — PoC/harness error or budget limit (`poc-error: ...` / `budget: ...`), shown explicitly and never silently dropped or misclassified as a refutation.
4. **Fix (Red-vs-Blue tournament — Day 4):** A Blue agent patches confirmed findings; a Red agent retries the PoC and variants against the patch before opening a fix PR.
5. **Report (Objection Ledger — Days 1–4):** Every claim, PoC transcript, verdict, and counter-evidence item is recorded in a typed objection ledger (JSON, rendered UI, SARIF/OpenVEX).

## Architecture & Repository Layout (Day 1)

```
sentrymesh/
├── schemas.py             # Validated evidence dataclasses (Claim, PoCResult, LedgerEntry, Verdict)
├── sandbox/manager.py     # Isolated PoC runner: Docker (deploy VPS) + Prover-Lite fallback (bwrap + rlimits)
├── prover/
│   ├── prover.py          # Exploit-Prover v0: planning, bounded PoC revisions (<=3), refutation checks
│   └── templates.py       # Deterministic Day-1 PoC templates (Python path-traversal/pickle, JS path-traversal)
├── orchestrator/graph.py  # Stateful step runner, SQLite checkpoints, wall/run budgets, JSONL events + HTML trace
├── ledger/store.py        # Objection ledger JSON persistence and summary metrics
└── stage0/                # Placeholder for Day-2 deterministic scanner adapters
scripts/
└── run_day1.py            # End-to-end Day-1 runner -> runs/day1-results.json + BUILDLOG.md
tests/
├── dev_cases/             # 4 Day-1 development fixtures (Python & Node.js, vulnerable + fixed)
└── test_day1.py           # Stdlib unittest suite (verdicts, revisions, poc-error guard, SQLite resume)
```

See [`BUILDLOG.md`](./BUILDLOG.md) for measured Day-1 execution metrics, sandbox backend probe results, and current Day-1 limitations.

## Quickstart (Day 1)

Requires Python 3.10+ (stdlib only on Day 1) and Node.js 20+ for JS PoC execution (`docker` or `bwrap` recommended for sandbox isolation):

```bash
# Run the 4 dev cases end-to-end and regenerate runs/day1-results.json + BUILDLOG.md
python3 scripts/run_day1.py

# Run the Day-1 unit & integration test suite
python3 -m unittest discover -s tests -v
```

## Third-Party Tools & Benchmark Corpus Disclosure

- **Deterministic scanners (Stage 0, wired Day 2):** [`osv-scanner`](https://github.com/google/osv-scanner), [`gitleaks`](https://github.com/gitleaks/gitleaks), [`semgrep`](https://github.com/semgrep/semgrep), and [`tree-sitter`](https://tree-sitter.github.io/tree-sitter/) are open-source third-party tools invoked as candidate finders; SentryMesh does not claim authorship of these scanners.
- **Sandbox runtimes:** Isolated execution uses [Docker](https://www.docker.com/) (`python:3.12-slim`, `node:20-slim`) where host kernel privileges permit container creation, with automatic fallback to **Prover-Lite** ([Bubblewrap `bwrap`](https://github.com/containers/bubblewrap) user/net/mount namespaces + POSIX `setrlimit`), explicitly labeled on every result.
- **Benchmark corpus (Validation Benchmarks, Days 5–6):** Evaluation benchmarks are built from real, publicly disclosed open-source CVE fix commits (tested at the pre-fix snapshot against ground-truth fix locations), supplemented where stated with clearly labeled OWASP-Benchmark-style synthetic fixtures. Day-1 `tests/dev_cases/` are small hand-written development fixtures used strictly for bringing up the proof loop.
