"""Stage 0 deterministic finders: osv-scanner, gitleaks, semgrep (Day 2).

Stage 0 output is *candidates*, never verdicts. ``scanners`` runs the
three tools and parses their JSON into RawFinding records; ``normalize``
turns those into Candidate records; ``claims`` promotes the candidates
that fall in a Prover-supported class to typed Claim objects.
"""
