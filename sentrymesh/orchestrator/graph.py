"""Orchestrator skeleton (Day 1): ordered named steps, SQLite checkpoint after
every step, a budget envelope, and a JSONL event log that renders to a bare
static trace page. Deliberately minimal — the live DAG UI is Day 4 work.
"""
from __future__ import annotations

import html
import json
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class BudgetEnvelope:
    max_wall_s: float = 300.0
    max_sandbox_runs: int = 20
    started_monotonic: float = field(default_factory=time.monotonic)

    def elapsed_s(self) -> float:
        return time.monotonic() - self.started_monotonic

    def wall_left_s(self) -> float:
        return self.max_wall_s - self.elapsed_s()

    def check_wall(self) -> None:
        if self.wall_left_s() <= 0:
            raise BudgetExceeded(f"wall-clock budget exhausted ({self.max_wall_s:.0f}s)")

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("started_monotonic")
        return d


class EventLog:
    """Append-only JSONL event stream for one job."""

    def __init__(self, path: Path, job_id: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.job_id = job_id

    def emit(self, kind: str, **data: Any) -> dict:
        ev = {"ts": _now(), "job_id": self.job_id, "kind": kind, **data}
        with self.path.open("a") as f:
            f.write(json.dumps(ev, default=str) + "\n")
        return ev

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(ln) for ln in self.path.read_text().splitlines() if ln.strip()]


class Checkpointer:
    """SQLite checkpoint store: one row per (job, step) status change."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS checkpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL, step TEXT NOT NULL, status TEXT NOT NULL,
                ts TEXT NOT NULL, output TEXT)""")

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def save(self, job_id: str, step: str, status: str, output: Any = None) -> None:
        payload = None if output is None else json.dumps(output, default=str)
        with self._conn() as c:
            c.execute("INSERT INTO checkpoints (job_id, step, status, ts, output) VALUES (?,?,?,?,?)",
                      (job_id, step, status, _now(), payload))

    def completed_output(self, job_id: str, step: str) -> tuple[bool, Any]:
        with self._conn() as c:
            row = c.execute("SELECT status, output FROM checkpoints WHERE job_id=? AND step=? "
                            "ORDER BY id DESC LIMIT 1", (job_id, step)).fetchone()
        if row and row[0] == "done":
            return True, (json.loads(row[1]) if row[1] is not None else None)
        return False, None

    def history(self, job_id: str) -> list[dict]:
        with self._conn() as c:
            rows = c.execute("SELECT step, status, ts FROM checkpoints WHERE job_id=? ORDER BY id",
                             (job_id,)).fetchall()
        return [{"step": s, "status": st, "ts": ts} for s, st, ts in rows]


StepFn = Callable[[dict], Any]


class Graph:
    """Tiny graph runner: ordered named steps over a shared state dict.

    Each step's output must be JSON-serializable; it is checkpointed so a
    re-run with the same job id resumes after the last completed step.
    """

    def __init__(self, job_id: str, steps: list[tuple[str, StepFn]], checkpointer: Checkpointer,
                 events: EventLog, budget: BudgetEnvelope):
        names = [n for n, _ in steps]
        if len(set(names)) != len(names):
            raise ValueError("step names must be unique")
        self.job_id, self.steps, self.ckpt, self.events, self.budget = job_id, steps, checkpointer, events, budget

    def run(self, state: Optional[dict] = None) -> dict:
        state = dict(state or {})
        self.events.emit("job_started", steps=[n for n, _ in self.steps], budget=self.budget.to_dict())
        for name, fn in self.steps:
            done, out = self.ckpt.completed_output(self.job_id, name)
            if done:
                state[name] = out
                self.events.emit("step_resumed", step=name, note="output restored from SQLite checkpoint")
                continue
            self.budget.check_wall()
            self.ckpt.save(self.job_id, name, "running")
            self.events.emit("step_started", step=name)
            t0 = time.monotonic()
            try:
                out = fn(state)
            except Exception as e:
                self.ckpt.save(self.job_id, name, "failed", {"error": f"{type(e).__name__}: {e}"})
                self.events.emit("step_failed", step=name, error=f"{type(e).__name__}: {e}")
                raise
            state[name] = out
            self.ckpt.save(self.job_id, name, "done", out)
            self.events.emit("step_done", step=name, duration_s=round(time.monotonic() - t0, 3))
        self.events.emit("job_done", elapsed_s=round(self.budget.elapsed_s(), 3))
        return state


def render_trace_html(events: list[dict], out_path: Path, title: str = "SentryMesh trace") -> Path:
    """Bare static trace page: one table row per event (no JS, no styling framework)."""
    rows = []
    for ev in events:
        data = {k: v for k, v in ev.items() if k not in ("ts", "job_id", "kind")}
        rows.append(
            f"<tr class='{html.escape(ev.get('kind', ''))}'><td>{html.escape(ev.get('ts', ''))}</td>"
            f"<td><b>{html.escape(ev.get('kind', ''))}</b></td>"
            f"<td><code>{html.escape(json.dumps(data, default=str))}</code></td></tr>")
    job = html.escape(events[0]["job_id"]) if events else "(no events)"
    doc = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{html.escape(title)} — {job}</title>
<style>body{{font-family:monospace;margin:1.5em}}table{{border-collapse:collapse}}
td{{border:1px solid #ccc;padding:4px 8px;vertical-align:top}}tr.poc_done td{{background:#f4f8ff}}
tr.verdict td{{background:#fff8e6}}</style></head>
<body><h1>{html.escape(title)}</h1><p>job: {job} — {len(events)} events (static render of events.jsonl)</p>
<table><tr><th>ts (UTC)</th><th>event</th><th>data</th></tr>
{chr(10).join(rows)}
</table></body></html>
"""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc)
    return out_path
