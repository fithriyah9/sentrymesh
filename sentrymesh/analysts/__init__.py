"""Reasoning analysts (Day 3): tool-less readers over quarantined slices.

Analysts never scan and never execute. Intake hands them one bounded
evidence pack per claim (see ``quarantine``); each analyst returns one
schema-validated ``AnalystJudgment``. Judgments annotate the Prover's
queue — the verdict still comes only from sandbox execution.
"""
