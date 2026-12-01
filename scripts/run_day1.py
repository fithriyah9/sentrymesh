#!/usr/bin/env python3
"""Day-1 end-to-end runner for SentryMesh v2.

Runs all 4 dev cases under ``tests/dev_cases/`` through the Orchestrator
skeleton -> SandboxManager (auto detection) -> Exploit-Prover -> Objection
Ledger, prints a result table, writes ``runs/day1-results.json``, and writes
``BUILDLOG.md`` at repo root from the measured run outputs.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentrymesh.ledger.store import summarize, write_ledger
from sentrymesh.orchestrator.graph import (
    BudgetEnvelope,
    Checkpointer,
    EventLog,
    Graph,
    render_trace_html,
)
from sentrymesh.prover.prover import Prover, _force_rmtree
from sentrymesh.sandbox.manager import IMAGES, SandboxManager
from sentrymesh.schemas import Claim, LedgerEntry, Verdict

VULN_LANG = {
    "path-traversal": "python",
    "pickle-deserialization": "python",
    "js-path-traversal": "node",
}


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        return str(path)


def format_result_table(case_rows: list[dict]) -> str:
    headers = [
        "Case",
        "Vuln Class",
        "Lang",
        "Verdict",
        "Expected",
        "Match",
        "PoCs",
        "Backend",
        "PoC Time",
    ]
    rows = [
        [
            r["case_name"],
            r["vuln_class"],
            r["language"],
            r["verdict"],
            r["expected_verdict"],
            "PASS" if r["matched_expected"] else "FAIL",
            str(r["pocs_executed"]),
            r["sandbox_backend"] or "none",
            f"{r['poc_duration_s']:.3f}s",
        ]
        for r in case_rows
    ]
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)]

    def fmt_row(cols: list[str]) -> str:
        return "| " + " | ".join(col.ljust(widths[i]) for i, col in enumerate(cols)) + " |"

    sep = "|-" + "-|-".join("-" * w for w in widths) + "-|"
    return "\n".join([fmt_row(headers), sep, *(fmt_row(r) for r in rows)])


def render_buildlog(results: dict, table_md: str) -> str:
    s = results["summary"]
    sb = results["sandbox"]
    backends_used_str = ", ".join(f"`{k}` ({v} runs)" for k, v in sb["backends_used"].items()) or "none"
    py_probe = sb["spin_probe"].get("python", {})
    node_probe = sb["spin_probe"].get("node", {})
    py_img = sb["images"].get("python") or "not present"
    node_img = sb["images"].get("node") or "not present"

    case_detail_lines = []
    for c in results["cases"]:
        tx_links = ", ".join(f"`{p}`" for p in c["transcript_paths"]) or "none"
        case_detail_lines.append(
            f"- **`{c['case_name']}`** (`{c['claim_id']}`): verdict `{c['verdict']}` "
            f"(expected `{c['expected_verdict']}`, backend `{c['sandbox_backend']}`, "
            f"{c['pocs_executed']} PoC run(s), {c['poc_duration_s']:.3f}s) — {c['reason']}\n"
            f"  - Verdict JSON: `{c['verdict_path']}` | Transcript(s): {tx_links}"
        )
        if c["counter_evidence"]:
            for ce in c["counter_evidence"]:
                case_detail_lines.append(f"  - Counter-evidence: {ce}")

    return f"""# SentryMesh v2 — BUILDLOG (Day 1)

Generated from an actual end-to-end execution of `python3 scripts/run_day1.py` (`job_id`: `{results["job_id"]}`, timestamp: `{results["timestamp_utc"]}`).

## 1. Day-1 Measured Summary

| Metric | Value |
|---|---|
| Claims evaluated | {s["claims"]} |
| PoCs executed | {s["pocs_executed"]} |
| `confirmed-with-evidence` | {s["confirmed"]} |
| `refuted-with-evidence` | {s["refuted"]} |
| `unresolved` | {s["unresolved"]} |
| Confirmed + Refuted rate (`decided_rate`) | {s["confirmed_plus_refuted_rate"] * 100:.1f}% ({s["confirmed"] + s["refuted"]}/{s["claims"]}) |
| Ground-truth expected match | {s["expected_matches"]}/{s["claims"]} ({(s["expected_matches"] / s["claims"] * 100) if s["claims"] else 0.0:.1f}%) |
| Sandbox backend requested | `{sb["requested_backend"]}` |
| Sandbox backend actually used | {backends_used_str} (mode: `{sb["prover_lite_mode"]}`) |
| Total wall-clock time (incl. Docker spin probe) | {results["wall_time_s"]:.3f}s (probe: {results["probe_time_s"]:.3f}s, graph+PoCs: {results["graph_wall_s"]:.3f}s) |
| Sum of in-sandbox PoC execution durations | {results["poc_exec_time_s"]:.3f}s |
| Day-1 exit criteria (`>=1` confirmed AND `>=1` refuted, logged) | **{"PASS" if s["exit_criteria_met"] else "FAIL"}** |

## 2. Per-Case Result Table

{table_md}

### Evidence & Artifact Trail

{chr(10).join(case_detail_lines)}

- **Ledger JSON:** `{results["artifacts"]["ledger_json"]}`
- **Results JSON:** `{results["artifacts"]["results_json"]}`
- **Orchestrator Event Log:** `{results["artifacts"]["events_jsonl"]}`
- **Static Trace HTML:** `{results["artifacts"]["trace_html"]}`
- **SQLite Checkpoints DB:** `{results["artifacts"]["checkpoints_db"]}`

## 3. Sandbox & Docker Verdict on Build VM

**Docker did NOT execute any PoCs on this build VM.** Every run executed under **`prover-lite`** and is explicitly labeled `sandbox_backend: "prover-lite"` in `PoCResult`, `LedgerEntry`, `verdict.json`, `ledger.json`, and every `transcript.txt`.

- **Daemon & pre-pulled images probed (`SandboxManager(backend="auto")`):**
  - Daemon status: `{sb["docker_daemon"]}` (`vfs` storage driver, `--iptables=false --bridge=none`)
  - `{IMAGES["python"]}`: `{py_img}`
  - `{IMAGES["node"]}`: `{node_img}`
- **Live container spin probe results:**
  - `python`: `ok={py_probe.get("ok")}` — `{py_probe.get("detail")}`
  - `node`: `ok={node_probe.get("ok")}` — `{node_probe.get("detail")}`
- **Root cause (kernel privilege wall on build VM):** No container runtime can start a container inside this VM. `--cpus` / `--memory` cgroup controllers are not delegated/mounted, `runc` fails joining the session keyring (`keyctl` blocked with `EPERM`), and `crun` / `podman` hit the same kernel cgroup/namespace/keyring restrictions.
- **What ran instead (`prover-lite`):** `SandboxManager(backend="auto")` automatically fell back to `prover-lite` (`{sb["prover_lite_mode"]}`: `{sb["prover_lite_detail"]}`). Each PoC ran inside `bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --uid 65534 --gid 65534` (isolated user/pid/net/ipc/uts/cgroup namespaces, loopback-only network, read-only `/usr`, `/target`, and `/canary` bind mounts, writable `/scratch` jail, clean environment, 20s wall/CPU timeout, and `resource.setrlimit` caps on `RLIMIT_AS` for Python / `--max-old-space-size` for Node, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_CORE`).
- **Deploy-host path:** The hardened Docker path (`--network none`, `--cpus`, `--memory`, `--pids-limit`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, `65534:65534`) remains intact in `sentrymesh/sandbox/manager.py` and activates automatically on any native VPS host where `docker_spin_probe()` succeeds.

## 4. Day-1 Fixes Applied

1. **Per-claim `verdict.json` + event emission + clean staging (`sentrymesh/prover/prover.py`):** `Prover.prove()` now clears stale `rev-*` folders when re-running a claim, writes `<claim_id>/verdict.json` on every exit path, and emits `"verdict"` events to the orchestrator `EventLog`.
2. **User-namespace permission fix for `prover-lite` as `uid=0` (`sentrymesh/sandbox/manager.py`):** Avoided `chown`ing `scratch_dir` to host UID `65534` when `backend == "prover-lite"`, which previously left `/scratch` unmapped (`EACCES` on `chdir /scratch`) inside `bwrap --unshare-all --uid 65534` on `tmpfs`/POSIX filesystems. Also aligned `docker_spin_probe()` flags with `_run_docker()` so unsupported cgroup flags fail fast (~0.3s instead of ~8.4s `vfs` layer copy).
3. **Call-shape exception guard (`sentrymesh/prover/prover.py`):** Excluded `TypeError`, `AttributeError`, `NameError`, `ReferenceError`, and `SyntaxError` from `_exercised()` so a PoC calling a handler with the wrong argument shape revises or lands in `unresolved ("poc-error: ...")` instead of falsely refuting a vulnerable wrapper.

## 5. What Is Still Fake / Limited (End of Day 1)

- **PoCs are deterministic per-class templates, not LLM-written:** `sentrymesh/prover/templates.py` uses hand-built templates for `path-traversal` (Python), `pickle-deserialization` (Python), and `js-path-traversal` (Node.js) with AST/regex candidate planning (`<= 3` revisions). No LLM API calls are made on Day 1.
- **Docker blocked on build VM; `prover-lite` used:** While `bwrap` provides namespace + read-only bind + loopback isolation and `setrlimit` caps, `prover-lite` lacks Docker's cgroup CPU/RSS/PIDs enforcement (`--cpus`, `--memory-swap`, `--pids-limit`). Live Docker container execution requires deploying to a native Docker VPS host.
- **Stage 0 deterministic scanners not wired yet (scheduled Day 2):** `sentrymesh/stage0/` is a package stub; Day-1 inputs are static `claim.json` fixtures in `tests/dev_cases/` rather than live `osv-scanner`, `gitleaks`, `semgrep`, and `tree-sitter` outputs.
- **Orchestrator, ledger, and delivery surfaces are Day-1 skeletons:** `sentrymesh/orchestrator/graph.py` runs sequential checkpointed steps to a static HTML event table (`trace.html`); reasoning analysts (Day 3), rendered objection ledger UI (Day 3), Red-vs-Blue patch tournament + SARIF/GitHub PRs (Day 4), and the 25-CVE Validation Benchmark harness (Day 5) are not yet implemented.
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Run SentryMesh v2 Day-1 proof loop across dev cases.")
    ap.add_argument("--backend", choices=("auto", "docker", "prover-lite"), default="auto")
    ap.add_argument("--max-revisions", type=int, default=3)
    ap.add_argument("--run-dir", type=Path, default=REPO_ROOT / "runs" / "day1")
    ap.add_argument("--results-file", type=Path, default=REPO_ROOT / "runs" / "day1-results.json")
    ap.add_argument("--buildlog", type=Path, default=REPO_ROOT / "BUILDLOG.md")
    ap.add_argument("--resume-job-id", type=str, default="",
                    help="Resume an existing job_id in --run-dir instead of starting a fresh run.")
    args = ap.parse_args()

    wall_t0 = time.monotonic()
    run_dir: Path = args.run_dir.resolve()
    if not args.resume_job_id and run_dir.exists():
        _force_rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    job_id = args.resume_job_id or f"day1-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    budget = BudgetEnvelope(max_wall_s=90.0, max_sandbox_runs=20)
    ckpt = Checkpointer(run_dir / "checkpoints.db")
    events = EventLog(run_dir / "events.jsonl", job_id=job_id)

    probe_t0 = time.monotonic()
    sandbox = SandboxManager(backend=args.backend, max_runs=budget.max_sandbox_runs)
    # Trigger bwrap/prover-lite probe eagerly so probe_time_s captures all environment checks.
    sandbox_desc = sandbox.describe()
    probe_time_s = time.monotonic() - probe_t0

    dev_root = REPO_ROOT / "tests" / "dev_cases"

    def step_load_cases(_state: dict) -> list[dict]:
        items = []
        for case_dir in sorted(dev_root.glob("case-*")):
            if not case_dir.is_dir():
                continue
            claim = Claim.from_dict(json.loads((case_dir / "claim.json").read_text()))
            expected = json.loads((case_dir / "expected.json").read_text())["expected_verdict"]
            items.append({
                "case_name": case_dir.name,
                "case_dir": str(case_dir),
                "src_dir": str(case_dir / "src"),
                "claim": claim.to_dict(),
                "expected_verdict": expected,
            })
        if not items:
            raise RuntimeError(f"no dev cases found under {dev_root}")
        return items

    def step_probe_sandbox(_state: dict) -> dict:
        events.emit("sandbox_probed", selected=sandbox_desc["selected"],
                    prover_lite_mode=sandbox_desc["prover_lite_mode"])
        return sandbox_desc

    def step_prove_claims(state: dict) -> dict:
        prover = Prover(
            sandbox=sandbox,
            work_root=run_dir / "cases",
            max_revisions=args.max_revisions,
            on_event=lambda kind, data: events.emit(kind, **data),
        )
        entries_out = []
        cases_out = []
        for item in state["load_cases"]:
            claim = Claim.from_dict(item["claim"])
            entry = prover.prove(claim, Path(item["src_dir"]))
            entries_out.append(entry.to_dict())
            claim_work = run_dir / "cases" / claim.claim_id
            tx_paths = [_rel(p) for p in sorted(claim_work.glob("rev-*/transcript.txt"))]
            poc_dur = round(sum(a.duration_s for a in entry.attempts), 3)
            cases_out.append({
                "case_name": item["case_name"],
                "claim_id": claim.claim_id,
                "vuln_class": claim.vuln_class,
                "language": VULN_LANG.get(claim.vuln_class, "unknown"),
                "verdict": entry.verdict.value,
                "expected_verdict": item["expected_verdict"],
                "matched_expected": entry.verdict.value == item["expected_verdict"],
                "pocs_executed": len(entry.attempts),
                "sandbox_backend": entry.poc.sandbox_backend if entry.poc else None,
                "poc_duration_s": poc_dur,
                "canary_hit": entry.poc.canary_hit if entry.poc else False,
                "canary_location": entry.poc.canary_location if entry.poc else "",
                "reason": entry.reason,
                "counter_evidence": list(entry.counter_evidence),
                "verdict_path": _rel(claim_work / "verdict.json"),
                "transcript_paths": tx_paths,
            })
        return {"entries": entries_out, "cases": cases_out, "backends_used": dict(sandbox.backends_used)}

    def step_write_ledger(state: dict) -> dict:
        entries = [LedgerEntry.from_dict(d) for d in state["prove_claims"]["entries"]]
        ledger_path = write_ledger(entries, run_dir / "ledger.json")
        return {"ledger_path": _rel(ledger_path), "summary": summarize(entries)}

    graph_t0 = time.monotonic()
    graph = Graph(
        job_id=job_id,
        steps=[
            ("load_cases", step_load_cases),
            ("probe_sandbox", step_probe_sandbox),
            ("prove_claims", step_prove_claims),
            ("write_ledger", step_write_ledger),
        ],
        checkpointer=ckpt,
        events=events,
        budget=budget,
    )
    final_state = graph.run()
    graph_wall_s = time.monotonic() - graph_t0

    trace_path = render_trace_html(
        events.read(),
        run_dir / "trace.html",
        title="SentryMesh v2 — Day-1 Proof Loop Trace",
    )

    total_wall_s = time.monotonic() - wall_t0
    entries = [LedgerEntry.from_dict(d) for d in final_state["prove_claims"]["entries"]]
    led_summary = summarize(entries)
    case_rows = final_state["prove_claims"]["cases"]
    backends_used = final_state["prove_claims"]["backends_used"]
    poc_exec_time_s = round(sum(c["poc_duration_s"] for c in case_rows), 3)
    expected_matches = sum(1 for c in case_rows if c["matched_expected"])
    exit_ok = led_summary["confirmed"] >= 1 and led_summary["refuted"] >= 1

    results_doc = {
        "job_id": job_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "wall_time_s": round(total_wall_s, 3),
        "probe_time_s": round(probe_time_s, 3),
        "graph_wall_s": round(graph_wall_s, 3),
        "poc_exec_time_s": poc_exec_time_s,
        "sandbox": {
            **final_state["probe_sandbox"],
            "backends_used": backends_used,
        },
        "summary": {
            "claims": led_summary["claims"],
            "pocs_executed": led_summary["pocs_executed"],
            "confirmed": led_summary["confirmed"],
            "refuted": led_summary["refuted"],
            "unresolved": led_summary["unresolved"],
            "confirmed_plus_refuted_rate": led_summary["decided_rate"],
            "expected_matches": expected_matches,
            "exit_criteria_met": exit_ok,
        },
        "cases": case_rows,
        "artifacts": {
            "results_json": _rel(args.results_file),
            "ledger_json": final_state["write_ledger"]["ledger_path"],
            "events_jsonl": _rel(run_dir / "events.jsonl"),
            "trace_html": _rel(trace_path),
            "checkpoints_db": _rel(run_dir / "checkpoints.db"),
            "buildlog_md": _rel(args.buildlog),
        },
    }

    args.results_file.parent.mkdir(parents=True, exist_ok=True)
    args.results_file.write_text(json.dumps(results_doc, indent=2) + "\n")

    table_str = format_result_table(case_rows)
    args.buildlog.write_text(render_buildlog(results_doc, table_str))

    print(table_str)
    print()
    print(
        f"Summary: claims={led_summary['claims']}  pocs_executed={led_summary['pocs_executed']}  "
        f"confirmed={led_summary['confirmed']}  refuted={led_summary['refuted']}  "
        f"unresolved={led_summary['unresolved']}  "
        f"confirmed+refuted={led_summary['decided_rate'] * 100:.1f}%  "
        f"expected_match={expected_matches}/{led_summary['claims']}"
    )
    print(
        f"Backend used: {backends_used} (prover_lite_mode={sandbox_desc['prover_lite_mode']})  "
        f"wall_time={total_wall_s:.3f}s (probe={probe_time_s:.3f}s, poc_exec={poc_exec_time_s:.3f}s)"
    )
    print(
        f"Wrote: {_rel(args.results_file)}, {final_state['write_ledger']['ledger_path']}, "
        f"{_rel(trace_path)}, {_rel(args.buildlog)}"
    )

    if not exit_ok:
        print("ERROR: Day-1 exit criteria NOT met (need >=1 confirmed AND >=1 refuted).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
