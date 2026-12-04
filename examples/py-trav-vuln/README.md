# Example target: py-trav-vuln

Verbatim copy of the benchmark corpus case `tests/bench_cases/py-trav-vuln/`
(the corpus copy stays vulnerable — it is ground truth). This example copy
exists so the tournament's graduated patch for the case can be reviewed as a
real pull request: commit 1 imports the vulnerable target unchanged, commit 2
applies Blue's graduated `fix.patch` verbatim (strategy
`realpath-containment`, revision 1 — original PoC refuted on the patched
tree, full Red variant library stopped, benign behaviour intact).

Full evidence: the run ledger for case `py-trav-vuln` in the official
corpus-v2 benchmark (see `docs/VERIFICATION.md` for how to reproduce it).
