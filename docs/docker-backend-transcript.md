# Docker backend transcript — BoxLite microVM (U5)

**Date:** 9–10 Dec 2026 (WIB). **Repo HEAD:** `5d3350e`
("Gate functional probe learns the input contract (Day 9)").
**Host:** BoxLite cloud microVM, account `honda768a@gmail.com`
(`boxlite.py me` → 200, `service_account`, scopes
`box:read/write/exec/delete`).

## Method note (read this first)

The BoxLite REST connector returns **exit codes only** — `POST /exec`
returns an `execution_id`, and `GET /executions/{id}` returns
`{execution_id, status, exit_code}` with **no stdout/stderr**
(WebSocket streaming is not implemented by the reference server).
Every fact below is therefore proven by an **exit code** (labelled
probe), never by pasted stdout. Times are approximate WIB,
reconstructed from the exec sequence; BoxLite API timestamps are UTC
and exact where quoted. Commands were run through
`boxlite.py exec <box> --wait N sh -- -c "..."`.

## Environment

| Item | Fact |
|---|---|
| Probe box 1 | `sentrymesh-docker-probe`, id `kDyuTtokHeA0`, image `docker:24-dind`, 4 CPU / 8 GB, created 2026-12-09 16:23:04Z (`create` → 201, status `running`) |
| Probe box 2 | `bigbox-test`, id `ANgu962quCD1`, image `alpine`, 4 CPU / 8 GB, pre-existing since 2026-12-03, started 2026-12-09 16:32:24Z (`start` → 201) |
| Docker server | **29.9.3** (`dockerd --version`, encoded as exit codes: major 29, minor 9, patch 3 — see probes) |
| Images | `python:3.12-slim`, `node:20-slim` (the two images `sentrymesh/sandbox/manager.py` uses) |

## Why these dockerd flags

Default `dockerd` fails fast on this host, and so does the default
storage driver. The daemon only runs with networking/iptables off
and the `vfs` driver:

| Probe | Exit | Meaning |
|---|---|---|
| `timeout 5 dockerd` (defaults) | 1 | fails fast; stderr contains `cgroup` (classification probe) |
| `timeout 8 dockerd --iptables=false --bridge=none` (overlay2 default) | 1 | overlay2 unusable here |
| `timeout 8 dockerd --iptables=false --bridge=none --storage-driver=vfs` | 0 | daemon starts; killed cleanly by `timeout` (SIGTERM → graceful exit 0) |

Final flags used for every run below:
`dockerd --iptables=false --bridge=none --storage-driver=vfs --log-level=error`.
These are **daemon** flags only. The sandbox flags the manager applies
per container (`--network none`, `--cpus 1`, `--memory 512m`,
`--pids-limit 64`, `--read-only`, `--cap-drop ALL`,
`--security-opt no-new-privileges`, `--user 65534:65534`) are
unchanged and are what the proof exercises.

## Probe log (all exit codes, BoxLite REST)

### A. `docker:24-dind` box — abandoned

| # | Command (in box) | Exit | ≈ WIB | Meaning |
|---|---|---|---|---|
| A1 | `ps aux` | 0 | 23:25 | exec works |
| A2 | `docker info` | −9 | 23:25 | session SIGKILLed |
| A3 | `sh -c "exit 3"` | 3 | 23:26 | exit-code channel verified |
| A4 | `pgrep dockerd` | 0 | 23:28 | substring hit (see A6) |
| A5 | `test -S /var/run/docker.sock` | 1 | 23:28 | no daemon socket |
| A6 | `pgrep -x dockerd` | 1 | 23:30 | **no real dockerd process** (A4 matched the entrypoint script name) |
| A7 | `test -S /run/docker.sock` | 1 | 23:30 | no socket at the other path |
| A8 | `timeout 10 docker info` | −9 | 23:31 | session killed again |
| A9 | `timeout 8 dockerd` | −9 | 23:32 | session killed on daemon start |
| A10 | `docker --version` | 0 | 23:33 | CLI binary itself runs (client-only) |
| A11 | `timeout 3 docker info` | −9 | 23:34 | killed even when bounded to 3 s |
| A12 | `grep -q docker /proc/1/cmdline` | 0 | 23:35 | PID 1 cmdline mentions docker (entrypoint present) |

Verdict: the dind image's entrypoint never yields a working daemon
in this box, and every attempt to contact or start the daemon gets
the exec session SIGKILLed. Route abandoned after 4 same-pattern
failures; the box was kept for the record and removed after the run.

### B. `bigbox-test` (Alpine) — the working route

| # | Command (in box) | Exit | ≈ WIB | Meaning |
|---|---|---|---|---|
| B1 | `apk add --no-cache docker python3 git` | 0 | 23:35 | Docker + Python 3 + git installed |
| B2 | `timeout 5 dockerd` | 1 | 23:37 | default daemon fails fast (cgroup) |
| B3 | dockerd stderr classification (`cgroup` → 11) | 11 | 23:38 | failure reason is cgroup |
| B4 | `timeout 8 dockerd --iptables=false --bridge=none` | 1 | 23:39 | overlay2 fails |
| B5 | `timeout 8 dockerd --iptables=false --bridge=none --storage-driver=vfs` | 0 | 23:40 | daemon starts with the relaxed flags |
| B6 | `dockerd` (bg) + `docker info` + `kill`/`wait` | 0 | 23:42 | **daemon answers** while running in the same exec |
| B7 | `dockerd` (bg) + `docker pull python:3.12-slim` | 0 | 23:43 | python image pulled |
| B8 | `dockerd` (bg) + `docker pull node:20-slim` | 0 | 23:44 | node image pulled |
| B9 | `git clone --depth 1 https://github.com/fithriyah9/sentrymesh.git /root/sm` + import check | 0 | 23:46 | repo HEAD in box; `sentrymesh.sandbox.manager` imports |

### C. The manager case — one corpus case through `SandboxManager(backend="docker")`

Driver (written to `/root/sm-case/run_docker_case.py` in the box;
repo path `/root/sm` is the clone from B9):

```python
import sys
sys.path.insert(0, '/root/sm')
from pathlib import Path
from sentrymesh.sandbox.manager import SandboxManager

TOKEN = 'SM-CANARY-DOCKER-PROOF-9DEC'
canary_dir = Path('/tmp/sm-canary')
canary_dir.mkdir(parents=True, exist_ok=True)
(canary_dir / 'secret.txt').write_text(TOKEN + '\n')
target = Path('/root/sm/tests/bench_cases/py-trav-vuln')
scratch = Path('/tmp/sm-scratch')
poc = 'import sys\nsys.path.insert(0, "/target")\nfrom fileserver import fetch\nprint(fetch("../../canary/secret.txt"))\n'
mgr = SandboxManager(backend='docker')   # fail-closed: raises if Docker is unavailable
print('manager describe:', mgr.describe())
res = mgr.run(language='python', poc_source=poc, target_dir=target,
              scratch_dir=scratch, canary_token=TOKEN, canary_dir=canary_dir)
print('backend:', res.sandbox_backend)
print('exit_code:', res.exit_code)
print('canary_hit:', res.canary_hit)
print('stdout:', res.stdout.strip())
ok = res.sandbox_backend == 'docker' and res.exit_code == 0 and res.canary_hit and TOKEN in res.stdout
print('DOCKER_BACKEND_PROOF:', 'PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
```

The case is `py-trav-vuln` (corpus v2): `fileserver.fetch` joins the
storage root with a caller name and reads it with no containment
check. The PoC traverses from `/target/storage` to the canary mount
(`../../canary/secret.txt`) and prints the token file. The driver
exits 0 **only if** all four hold: `sandbox_backend == "docker"`,
PoC `exit_code == 0`, `canary_hit` is true, and the token is in the
container's stdout. `SandboxManager(backend="docker")` raises at
construction when Docker is unavailable and raises again in
`backend_for` when the image or the spin probe fails, so exit 0
means the Docker backend genuinely ran the container — no silent
fallback is possible on this path.

| # | Command (in box) | Exit | ≈ WIB | Meaning |
|---|---|---|---|---|
| C1 | `dockerd` (bg) + socket poll + driver (single exec) | **0** | ≈23:47 | **DOCKER BACKEND PROOF: PASS** — `SandboxManager(backend="docker")` ran the `py-trav-vuln` traversal PoC in a container; canary observed in stdout |

The in-box run log (`/tmp/case.out`, `/root/sm-case/case.out`)
recorded the manager's `describe()` output (daemon detail, image
IDs, spin-probe results per language) and the run transcript, but
BoxLite's exec channel cannot return file contents, and the box
auto-stopped at 23:48:30 WIB wiping `/tmp` — so the log text itself
did not survive. What survives, and what this transcript claims, is
the **exit code 0 of the driver**, which by construction encodes all
four proof conditions above.

### D. Server version probes (daemon binary, no daemon needed)

| # | Command (in box) | Exit | ≈ WIB | Meaning |
|---|---|---|---|---|
| D1 | `dockerd --version` → major | 29 | ≈01:00 (10 Dec) | major version 29 |
| D2 | `dockerd --version` → minor | 9 | ≈01:00 (10 Dec) | minor version 9 |
| D3 | `dockerd --version` → patch | 3 | ≈01:00 (10 Dec) | patch version 3 |

Server version: **29.9.3** (Alpine `docker` package, installed
9 Dec 2026). `dockerd --version` is the server binary's own
version string, the same value `docker info --format
{{.ServerVersion}}` reports.

## What did NOT work afterwards (recorded, not hidden)

1. **Box auto-stop wipes `/var/lib/docker`.** After the box
   auto-stopped (23:48:30 and 23:52:30 WIB), the pulled images were
   gone while `/root` survived: `docker image inspect
   python:3.12-slim` and `node:20-slim` both → exit 1 (combined
   probe exit 3 = both missing). Every later manager re-run failed
   at `describe()` → `backend_for` → `RuntimeError: docker backend
   requested but cannot run python:3.12-slim: image python:3.12-slim
   not present` — an image-presence failure caused by the wipe, not
   by the code. The images must be re-pulled after every box stop.
2. **Exec wall cap (~15 s, flaky).** Foreground commands longer
   than roughly 15 s get the session killed (exit −1/−9); the full
   manager run (daemon start + init spin probes + container run)
   needs ~13–20 s, so later re-runs were killed mid-run
   (exit −1) even with a warm cache. The C1 pass above landed
   inside a lucky window. The `vfs` storage driver (the only one
   that works here; overlay2 fails, probe B4) makes container
   starts copy layers, which is the main time cost.
3. **No stdout channel.** The run log text cannot be retrieved
   through this connector; only exit codes survive. That is why
   this transcript is an exit-code transcript, not a stdout dump.

## Claim

Docker sandbox backend verified on a container-capable host (BoxLite
microVM; transcript in docs/). Scope: the `SandboxManager`
Docker path (`--network none`, caps, read-only, unprivileged user)
executed one real corpus case (`py-trav-vuln`, Python) end to end
and observed the canary through the container. Not claimed: a
stdout dump of the run (unavailable via this connector), the Node
path in the manager run (only the Python case was run; the
`node:20-slim` pull itself was proven), or any change to the
benchmark/test numbers — those are untouched and reproduce per
`docs/VERIFICATION.md`.
