"""GitHub webhook receiver core (Day 3, leftover Day-2 scope).

Framework-free on purpose: ``verify_signature`` + ``parse_event`` are
the security-critical parts and are unit-testable without a server.
A deployment wraps them in a thin HTTP handler that enqueues the
returned ``WebhookJob`` for Intake.

Security rules (DESIGN-V2 R2):
* The ``X-Hub-Signature-256`` HMAC is verified with a constant-time
  comparison *before* the payload is parsed or trusted.
* Only ``pull_request`` events with an actionable state produce a
  job; everything else is acknowledged and ignored.
* The job carries only what Intake needs (clone URL, head SHA, PR
  number) — no tokens cross this boundary.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass


@dataclass
class WebhookJob:
    repo_full_name: str
    clone_url: str
    head_sha: str
    pr_number: int
    action: str

    def to_dict(self) -> dict:
        return {"repo_full_name": self.repo_full_name,
                "clone_url": self.clone_url, "head_sha": self.head_sha,
                "pr_number": self.pr_number, "action": self.action}


def verify_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    """True iff ``signature_header`` is the valid sha256 HMAC of ``body``."""
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def parse_event(event: str, body: bytes) -> WebhookJob | None:
    """Parse a verified webhook body; None means 'ack and ignore'."""
    if event != "pull_request":
        return None
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    action = payload.get("action", "")
    if action not in ("opened", "synchronize", "reopened"):
        return None
    pr = payload.get("pull_request") or {}
    repo = payload.get("repository") or {}
    head = pr.get("head") or {}
    if not (repo.get("clone_url") and head.get("sha") and pr.get("number")):
        return None
    return WebhookJob(repo_full_name=repo.get("full_name", ""),
                      clone_url=repo["clone_url"], head_sha=head["sha"],
                      pr_number=int(pr["number"]), action=action)
