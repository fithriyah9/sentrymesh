"""Intake implementation (Day 2).

``intake_target`` snapshots a target into ``<dest_root>/<job_id>/target``
and writes a ``manifest.json`` next to it (relative path, size, sha256 for
every file). The snapshot is the only tree later stages may touch: Stage 0
scans it and the Prover stages its own copies from it, so the caller's
original tree is never scanned in place or executed in place.

Two source kinds:

* a local directory — copied (``.git``, ``node_modules``, ``__pycache__``
  and virtualenvs are excluded: they are not the target's own code);
* a git URL (``https://…``, ``git@…``, ``*.git``) — ``git clone --depth 1``
  with the hooks path pointed at an empty directory, so a cloned repo's
  own hooks/templates can never execute during intake.

Scope: Day 2 has no PR diff to scope against, so the scope is recorded
honestly as ``full-tree``. Diff scoping lands with the webhook work.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

_EXCLUDE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
_EXCLUDE_SUFFIXES = (".pyc", ".pyo")


@dataclass
class IntakeResult:
    job_id: str
    source: str
    source_kind: str  # "local-dir" | "git-url"
    workspace: Path  # <dest_root>/<job_id>
    target_dir: Path  # workspace / "target"
    files: list = field(default_factory=list)  # relative paths, sorted
    scope: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "job_id": self.job_id,
            "source": self.source,
            "source_kind": self.source_kind,
            "workspace": str(self.workspace),
            "target_dir": str(self.target_dir),
            "files": list(self.files),
            "scope": dict(self.scope),
        }


def _looks_like_git_url(source: str) -> bool:
    return source.startswith(("https://", "http://", "git@", "ssh://")) or source.endswith(".git")


def _inventory(root: Path) -> list[dict]:
    out = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            rel = path.relative_to(root).as_posix()
            data = path.read_bytes()
            out.append({"path": rel, "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest()})
    return out


def _clone(source: str, target_dir: Path, workspace: Path) -> None:
    empty_hooks = workspace / "empty-hooks"
    empty_hooks.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1")
    cmd = ["git", "-c", f"core.hooksPath={empty_hooks}", "clone", "--depth", "1",
           "--no-tags", source, str(target_dir)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"git clone failed (rc={proc.returncode}): {proc.stderr.strip()[:400]}")
    git_dir = target_dir / ".git"
    if git_dir.exists():
        shutil.rmtree(git_dir)  # snapshot is plain files; no VCS state crosses intake


def intake_target(source: str, dest_root: Path, job_id: str) -> IntakeResult:
    dest_root = Path(dest_root)
    workspace = dest_root / job_id
    target_dir = workspace / "target"
    if workspace.exists():
        shutil.rmtree(workspace)
    target_dir.mkdir(parents=True)

    if _looks_like_git_url(source):
        kind = "git-url"
        _clone(source, target_dir, workspace)
    else:
        kind = "local-dir"
        src = Path(source).resolve()
        if not src.is_dir():
            raise FileNotFoundError(f"intake source is not a directory: {source}")

        def _ignore(_dir: str, names: list[str]) -> list[str]:
            return [n for n in names if n in _EXCLUDE_DIRS or n.endswith(_EXCLUDE_SUFFIXES)]

        shutil.rmtree(target_dir)
        shutil.copytree(src, target_dir, ignore=_ignore)

    inventory = _inventory(target_dir)
    files = [item["path"] for item in inventory]
    scope = {"mode": "full-tree", "file_count": len(files),
             "note": "no PR diff available at intake (Day 2); whole snapshot is in scope"}
    manifest = {"job_id": job_id, "source": source, "source_kind": kind,
                "scope": scope, "files": inventory}
    (workspace / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return IntakeResult(job_id=job_id, source=source, source_kind=kind,
                        workspace=workspace, target_dir=target_dir,
                        files=files, scope=scope)
