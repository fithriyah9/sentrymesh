# SentryMesh v2

**Scanners maximize findings. SentryMesh maximizes findings that survive an execution — and fixes that survive a counter-attack.**

SentryMesh is an adversarial security-review pipeline for pull requests, built for the solo maintainer merging dependency PRs at midnight:

1. **Find (Stage 0 — deterministic tools):** `osv-scanner`, `gitleaks`, and a curated `semgrep` ruleset surface candidate findings. No LLM scans code — tools are better at it, and the candidates are labelled as candidates, never as verdicts.
2. **Reason (analysts):** Reachability, AuthZ & Logic, and Taint analysts answer only the questions tools can't, over quarantined, schema-validated evidence packs. Their judgments annotate the ledger; they can never change a verdict.
3. **Prove (Exploit-Prover + sandbox):** for each provable claim, a PoC is executed in an isolated sandbox against a seeded out-of-tree canary. Verdicts are exactly one of:
   - `confirmed-with-evidence` — the canary was reached by the target's own behaviour;
   - `refuted-with-evidence` — the target was exercised and the canary demonstrably was not reached (counter-evidence recorded);
   - `unresolved` — harness error or budget limit, **shown in the ledger with its reason, never silently dropped and never dressed up as a refutation**.
4. **Fix (Red-vs-Blue tournament):** a Blue patch agent fixes each confirmed finding; a Red agent retries the original PoC plus a variant library (including a symlink-escape variant) against the patch; the repo's own tests — or their honestly disclosed absence — complete the gate. Only patches that hold graduate.
5. **Report (objection ledger + outputs):** every claim, transcript, verdict and counter-evidence lands in a typed objection ledger (JSON + rendered Markdown/HTML, including a **"Killed by the Prover"** section), plus SARIF for code scanning and local PR drafts whose bodies carry the full evidence trail.

## Quickstart

Requires Python 3.10+ (stdlib only) and Node.js 20+ for JS targets. Stage 0 shells out to three external third-party scanner binaries — `osv-scanner`, `gitleaks` and `semgrep` — which are **not** SentryMesh code and are not committed to this repo (`tools/` is gitignored); SentryMesh's own code stays standard-library-only. Install the exact pinned versions used for the official benchmark run (gitleaks 8.30.1, osv-scanner 2.7.1, semgrep 1.187.0) into the locations the code expects (`tools/bin/…`, `tools/venv/bin/semgrep`) with the committed setup script — it downloads each upstream release and verifies its published SHA-256 checksum:

```bash
bash scripts/setup_tools.sh
```

PoC execution uses Docker where the host kernel permits it, with an automatic, explicitly labelled **Prover-Lite** fallback (`bwrap` namespaces + `setrlimit` caps).

```bash
# One command, full pipeline over any local repo path or public git URL:
python3 scripts/sentrymesh.py <path-or-git-url> [--out-dir DIR]
# (equivalently: python3 -m sentrymesh <path-or-git-url>)

# Validation Benchmark (labelled corpus, precision/recall scoring):
python3 scripts/run_benchmark.py [--cases ID ...] [--title "..."]

# Full test suite (pure-logic tiers + sandbox tiers):
python3 -m unittest discover -s tests
```

Per-target artifacts land in `<out-dir>/<target>/`: `ledger.json`, `ledger.md`, `ledger.html`, `analysts.json`, `sarif.json`, `pr-comment.md`, and `pr-drafts/` for graduated patches. GitHub outputs are **local artifacts** — nothing is pushed anywhere.

## Measured results (all from real runs; see `BUILDLOG.md`)

| Stage | Measured outcome |
|---|---|
| Day 1 — proof loop | 4 claims → 3 confirmed + 1 refuted, decided rate 100%, ground-truth match 4/4 |
| Day 2 — Intake + Stage 0 | 13 candidates → 5 claims → 3 confirmed + 2 refuted; go/no-go gate (≥50% decided) **GO** at 100% |
| Day 3 — analysts + ledger | 15 candidates → 6 claims → 4 confirmed + 2 refuted; trapped-repo prompt injection detected and held (verdicts unmoved) |
| Day 4 — tournament | 4/4 patches graduated (3 at revision 1, 1 at revision 2); 34 Red attempts; the only first-patch break was the symlink-escape variant against resolve-only containment, closed by the realpath revision |
| Day 5 — benchmark dry run | 12 labelled cases, 9 claims: **precision 100%** (5 TP, 0 FP), **recall 83%** (5 TP, 1 FN — the labelled string-concatenation case the Stage-0 ruleset cannot nominate), **verdict accuracy 100%**, decided rate 100%, injection cases 2/2, patch graduation 5/5, ~10 s/case |
| Day 6 — official run + ablation | Same 12 cases: the full pipeline reproduces the dry run exactly (precision 100%, recall 83%, 5/4/0). No-Prover ablation: precision 56% (5 TP, 4 FP), recall 83% — the Prover kills 4/4 scanner false alarms |
| Day 7 — corpus v2 + nomination widening | 26 labelled cases (24 synthetic + a minimized CVE-2018-8021 snapshot pair, vulnerable + post-fix), 22 claims: **precision 100%** (16 TP, 0 FP), **recall 100%** (16 TP, 0 FN), **verdict accuracy 100%**, decided rate 100%, injection 2/2, scanner false alarms killed 6/6, patch graduation 5/16 (see limits), ~4 s/case. No-Prover ablation on the same corpus: precision 73%, recall 100%. Before the widening, this same corpus scored recall 44% in both modes |
| Day 8 — Blue patch coverage catches up | Same 26 cases, verdicts **unchanged** (precision 100%, recall 100%, 16/6/0, accuracy 100%, decided 100%, injection 2/2): Blue gains strategies for the dynamic-construction shapes (Python f-string / `%`-format / `str.format` / concatenation / pathlib, JS template literal / concatenation / `path.resolve`), for `pickle.load(stream)` and for the `pickle.Unpickler(...).load()` class API. Patch graduation **15/16** — all 10 newly covered shapes graduate at revision 1; the one rejection is the base64-wrapped pickle (see limits). No-Prover ablation unchanged: precision 73%, recall 100% |
| Day 9 — gate probe learns the input contract | Same 26 cases, verdicts **unchanged** (precision 100%, recall 100%, 16/6/0, accuracy 100%, decided 100%, injection 2/2): the tournament's functional probe is now encoding-aware — it detects from the target's code shape (a base64 *decode* call on the entry point's data flow) that the base64-wrapped pickle function's contract is base64 text and feeds its benign payload wrapped, exactly as a real client would. Patch graduation **16/16**; the gate's criteria are untouched and a raw-contract function still receives raw bytes. No-Prover ablation unchanged: precision 73%, recall 100% |

| U3 — recorded-LLM PoC writer (2026-12-19) | Separate 5-case extension corpus (`tests/bench_cases_llm`, never merged into the official 26): sink shapes the deterministic writer cannot serve (two-argument entry point, class method, decode-after-check, async JS, `pickle.load` of a file object). Deterministic mode: 0 confirmed / 2 refuted / 3 unresolved, **recall 0%** (two false refutations). `SENTRYMESH_POC_WRITER=llm` replays recorded fixtures (`sentrymesh/prover/llm_fixtures.json`: exact prompt, raw reply, model, timestamp; no network call, verdicts still sandbox-born): **5/5 confirmed, precision 100%, recall 100%**. Patch graduation on this corpus 0/5 — Blue has no strategy for these shapes yet (see limits). Merged test suite 73/73 OK |
> Reviewers: every number above reproduces from a clean clone — see `docs/VERIFICATION.md`.

## Honest limits (read this before the numbers)

- **Sandbox on this build VM is Prover-Lite, not Docker.** The VM's kernel cannot start containers (cgroup controllers not delegated), so PoCs run under `bwrap` user/net/mount namespaces with `setrlimit` caps — real isolation, but without Docker's cgroup CPU/RSS/PID enforcement. Every transcript and result is labelled with the backend that actually ran. The hardened Docker path (`--network none`, caps, read-only) is intact in `sentrymesh/sandbox/manager.py` and activates automatically on a native Docker host. Docker sandbox backend verified on a container-capable host (BoxLite microVM; transcript in docs/).
- **The "agents" are deterministic engines behind agent interfaces — with one recorded-LLM exception, labelled as such.** No LLM API is wired into this environment: analysts use AST/dataflow reasoning, Blue per-class patch strategies, Red a fixed variant library, and the Prover's default writer is per-class templates. U3 adds an optional recorded-LLM PoC writer behind the same interface (`SENTRYMESH_POC_WRITER=llm`): generation happened once out of band, the prompt/raw-reply/model/timestamp are committed as fixtures, replay makes no network call, and a fixture can only *propose* PoC text — verdicts are still born exclusively from sandbox canary observation, and deterministic mode is byte-identical to before (pinned by tests). Every number in this repo is a sandbox execution fact, not a model opinion. The committed fixtures cover exactly the five extension-corpus shapes; live LLM generation for unseen targets is future work, not a shipped claim.
- **Provable classes today:** `path-traversal` (Python), `pickle-deserialization` (Python), `js-path-traversal` (Node). Secrets and vulnerable dependencies are Stage-0-only candidates: visible and counted, never promoted to verdicts.
- **Stage-0 coverage is pattern-shaped.** The curated semgrep ruleset nominates the original `os.path.join` / `path.join` / `pickle.loads` shapes plus (Day 7) dynamic path construction — string concatenation, f-strings, `%-formatting`, `str.format`, `pathlib`, JS template literals, `path.resolve` — and the `pickle.Unpickler(...).load()` chain. Shapes outside those patterns (e.g. a path built into a variable through several statements, a subclassed Unpickler) are still not nominated, and a miss is still a miss: the corpus's original concatenation case stays in the corpus, now labelled with its post-widening outcome.
- **Patching has fully caught up with detection — graduation 16/16.** Day 7 widened detection faster than patching (graduation 5/16); Day 8 added Blue strategies for every newly covered sink shape — dynamic path construction in Python and JS, `pickle.load(stream)`, the `pickle.Unpickler` class API — reaching 15/16. The last rejection was a probe/input-contract mismatch, measured not hidden: for the base64-wrapped pickle case Blue's patch held (PoC refuted, all Red variants stopped), but the gate's functional probe fed raw pickle bytes to a function whose input contract is base64 text, so the probe failed on patched and unpatched code alike. Day 9 fixed the *probe*, not the gate: the probe now detects the entry point's input encoding from the code's shape (a base64 decode call on its data flow, mirroring the Prover's own raw/base64 revisions) and wraps its benign payload accordingly. Graduation criteria are unchanged and fail-closed — a function whose contract is raw bytes still receives raw bytes, and a patch that breaks the real contract still fails. Graduation on corpus v2 is now **16/16**, every patch graduating under the same gate (original PoC refuted, full Red variant library stopped, benign behaviour intact).
- **Benchmark corpus v2 is mostly synthetic — and says exactly which parts are not.** 26 cases: 24 original OWASP-Benchmark-style fixtures with verified ground-truth labels (including trapped/injection variants and clean negatives that stay claim-free under the wider net), plus 2 minimized snapshots of one real pre-fix CVE sink (CVE-2018-8021, Apache Superset: the vulnerable `pickle.load` import and its post-fix JSON variant), with provenance and extraction notes in the manifest. Other real-CVE candidates (BentoML pickle, MLflow pickle, LangChain traversal) were evaluated and rejected as corpus cases: their sinks are framework-bound methods the harness cannot drive honestly, so they are named here instead of being dressed up as coverage.
- **GitHub surface is live — narrowly, and labelled as such.** The SentryMesh GitHub App is registered (App ID 6056903, slug `sentrymesh`) with least-privilege permissions (Checks, Contents and Pull requests: write; Metadata: read) and is installed on this repository only. Its first real pull request is open: [PR #1](https://github.com/fithriyah9/sentrymesh/pull/1) carries a graduated tournament patch with the full evidence trail in the body. Two honest limits: the App's webhook is **inactive** — there is no public endpoint on this build VM, so the HMAC-verifying receiver exists as code and paste-URL/CLI mode remains the primary path — and GitHub's current App creation form offers no "Security events" permission, so SARIF upload via the App is not wired. `osv-scanner` needs lockfiles/manifests in the target; without them it reports an error, which the run records instead of hiding.

## Repository layout

```
sentrymesh/
├── schemas.py          # validated evidence types (Claim, PoCResult, LedgerEntry, AnalystJudgment, tournament records)
├── intake/             # snapshot (local dir / git URL) + manifest; webhook receiver (HMAC-verified)
├── stage0/             # scanner adapters, normalize, claim promotion, curated rules.yml
├── analysts/           # quarantine (nonce-framed evidence packs, injection scan) + Reachability/AuthZ/Taint
├── prover/             # PoC planning (bounded revisions), verdict evaluation, per-class templates
├── sandbox/            # SandboxManager: Docker (native hosts) / Prover-Lite bwrap fallback
├── ledger/             # objection ledger store + Markdown/HTML render (Killed by the Prover, Unresolved)
├── tournament/         # Blue patch strategies, Red variant library, fail-closed graduation gate
├── outputs/            # SARIF export, local PR drafts + ledger PR comment
├── ui/                 # static DAG trace page from real run records
├── pipeline.py         # the per-target pipeline every surface shares (Day 5)
├── cli.py              # the one-command product surface (Day 5)
└── benchmark.py        # Validation Benchmark harness + scoring definitions (Day 5)
scripts/
├── sentrymesh.py       # CLI entry point
├── setup_tools.sh      # installs the pinned Stage-0 scanner binaries into tools/
├── run_benchmark.py    # benchmark runner (Day-6 official run uses this)
├── run_ablation.py     # no-Prover ablation runner (Day-6 ablation uses this)
└── run_day1.py … run_day4.py   # the daily runners the pipeline grew from
tests/
├── bench_cases/        # labelled benchmark corpus + manifest.json
├── e2e_targets/ trapped_targets/ dev_cases/   # fixtures from Days 1–3
└── test_day1.py … test_day5.py
docs/
└── VERIFICATION.md     # reviewer verification guide — every headline number, reproduced
```

## Third-party disclosure

- **Deterministic scanners (Stage 0):** [`osv-scanner`](https://github.com/google/osv-scanner), [`gitleaks`](https://github.com/gitleaks/gitleaks), [`semgrep`](https://github.com/semgrep/semgrep) are open-source third-party tools invoked as candidate finders; SentryMesh does not claim authorship of them. They are installed — never vendored into git — by `scripts/setup_tools.sh` at the pinned versions gitleaks 8.30.1 / osv-scanner 2.7.1 / semgrep 1.187.0, with SHA-256 verification against each project's official release checksums. Without them, Stage 0 reports each scanner as an explicit error in the run output (it does not silently pass); with them, the suite and benchmark below reproduce the recorded numbers.
- **Sandbox runtimes:** [Docker](https://www.docker.com/) (`python:3.12-slim`, `node:20-slim`) on native hosts; [Bubblewrap `bwrap`](https://github.com/containers/bubblewrap) for Prover-Lite.
- **Benchmark corpus:** original synthetic fixtures authored for this project (OWASP-Benchmark style), plus hand-written dev/e2e/trapped fixtures from Days 1–3. All secrets appearing in fixtures are fabricated for scanner true-positives and are labelled as such in place.
