# Docker SFC Scale-Out Testbed

This repository is a Python and Docker codebase for running a stateful UDP service-function chain:

`NF1 firewall → NF2 signature IDS → NF3 traffic monitor`

Each network function runs in its own container. A host-side controller starts the baseline chain, replays deterministic traffic, cold-starts optional replicas, enables new-flow steering, samples container resources, validates packet paths, and writes machine-readable run artifacts.

## Codebase architecture

The stack emulates two logical servers on one Docker host:

- `net_a` contains the traffic source, both dispatchers, and the baseline NF chain.
- `net_b` contains replicas started on demand.
- `link_gateway` is the only A↔B data-plane path and applies the configured `tc netem` delay. It is the only container with `NET_ADMIN`.
- `net_receiver` is an output-only network shared by NF3-A, NF3-B, and the neutral receiver. Final NF3→receiver delivery does not pass through the gateway.

The two dispatchers use a stable hash of `flow_id` and a fixed assignment seed. They pin existing flows to their original path and consider only eligible new flows for a replica path after that path is ready.

| Mode | Containers started at the burst | Offloaded path | A↔B crossings |
|---|---|---|---:|
| `S0` | None | Baseline chain on A | 0 |
| `S1` | `nf2_b` | NF1-A → NF2-B → NF3-A | 2 |
| `S2` | `nf1_b`, `nf2_b`, `nf3_b` | Full chain on B | 1 |

The main modules are:

| Path | Responsibility |
|---|---|
| `common/` | Versioned 512-byte UDP codec and buffered JSONL event logging |
| `nf/` | Stateful firewall, IDS, monitor, shared runtime, and per-NF Dockerfiles |
| `steering/` | Reusable stateful dispatcher image and HTTP policy endpoint |
| `link/` | Dual-homed UDP gateway and A↔B delay enforcement |
| `traffic/` | Seeded trace generation, open-loop replay, receiver, and RTT probes |
| `controller/` | Single-run orchestration, cold starts, validation, and resource sampling |
| `scripts/` | Calibration, experiment-matrix execution, and offline analysis entry points |
| `analysis/` | Analysis implementation and reproducible notebooks |
| `tests/` | Unit, localhost integration, Docker integration, and orchestration tests |

The complete wire format, state rules, endpoints, and environment variables are in [`docs/contracts.md`](docs/contracts.md). A diagram of the Docker networks and packet paths is in [`docs/architecture.md`](docs/architecture.md).

## Reference parameters used

The completed run used the following calibrated configuration. These values describe the existing trace set and matrix; a new calibration may choose different host-specific rates, readiness durations, deadline, and measured RTT floors.

| Parameter | Values used |
|---|---|
| Strategies | `S0`, `S1`, `S2` |
| NF CPU limit | `0.5` CPU per NF container |
| IDS work profile | `scan-8192` |
| Normal / overload arrival rate | `2.45` / `7.35` new flows/s |
| Burst durations | `4`, `8`, `15.5`, `31` s |
| Nominal A↔B RTT targets | `0.5`, `2`, `5` ms |
| Observed RTT floors on the original host | `1.706584`, `3.586375`, `6.892375` ms |
| Trace seeds | `31001`–`31005` |
| Offload fraction | `50%` of eligible new flows |
| Assignment / matrix seed | `20261115` / `20261117` |
| Packet deadline | `140` ms |
| Traffic phases | `20` s normal → burst → `20` s recovery |
| Flow shape | `20` packets, `100` ms spacing |
| Traffic mix | `85%` normal, `10%` suspicious, `5%` blocked flows |
| Datagram / IDS alert settings | `512` bytes; alert after `5` matching packets |
| Full matrix size | `3 × 4 × 3 × 5 = 180` conditions |

The calibration state and selection logic are documented in [`docs/calibration.md`](docs/calibration.md).

## Requirements

- Python 3.13 or newer
- Docker Engine or Docker Desktop 27+ with Docker Compose v2
- Enough Docker CPU, memory, and disk space for the matrix and raw JSONL artifacts
- Network access on the first build to pull the pinned `python:3.13-slim` base image
- Packages in `requirements-analysis.txt` only when running offline analysis

Run all commands from the repository root.

## Quick functional run

Build the images:

```sh
docker compose -f compose.yaml build
```

Run one strategy with the built-in deterministic sender:

```sh
python3 -m controller.run_one \
  --strategy S1 \
  --run-id quick-s1 \
  --results-dir results/quick-s1 \
  --one-way-delay-ms 1
```

Change `--strategy` to `S0` or `S2`. The controller creates an isolated Compose project, starts the required containers, checks health and packet paths, collects logs, and tears the stack down. Output is written below the supplied results directory.

## Rerun the complete experiment

### 1. Run calibration and freeze traces

Calibration finds a stable IDS work/rate combination, validates overload capacity, measures cold-start readiness and RTT, selects the deadline, and writes deterministic trace files:

```sh
python3 scripts/calibrate.py --stage preflight
python3 scripts/calibrate.py --stage all
```

The state is saved to `results/phase3-calibration/state.json`; frozen traces and manifests are written under `data/generated/`. Calibration is resumable by stage and can take many minutes because it runs multiple Docker trials.

To use explicit candidate settings instead of the search defaults, see:

```sh
python3 scripts/calibrate.py --help
```

### 2. Prepare and execute a matrix

Use a new matrix ID so previous artifacts remain immutable:

```sh
python3 scripts/run_matrix.py prepare --matrix-id sfc-rerun
python3 scripts/run_matrix.py pilot --matrix-id sfc-rerun
python3 scripts/run_matrix.py status --matrix-id sfc-rerun
python3 scripts/run_matrix.py run --matrix-id sfc-rerun
```

`prepare` verifies the calibration state and trace hashes, builds and records the exact image identities, exports a checksummed image archive, and creates a randomized paired design. `pilot` runs one three-strategy block before the full matrix. `run` skips already completed conditions, so the same command resumes an interrupted matrix.

To test the runner before committing to the full matrix, execute one paired block:

```sh
python3 scripts/run_matrix.py run --matrix-id sfc-rerun --max-blocks 1
```

If Docker loses the prepared images, restore the archived images without rebuilding:

```sh
python3 scripts/run_matrix.py restore-images --matrix-id sfc-rerun
```

Invalid attempts are retained for audit. A retry requires the exact condition ID and a reason:

```sh
python3 scripts/run_matrix.py retry --matrix-id sfc-rerun \
  --condition-id CONDITION_ID \
  --reason "documented invalidation reason"
```

Do not edit tracked source or rebuild images between `prepare` and completion; the runner checks code, trace, and image identity drift.

### 3. Generate analysis outputs

Create a separate analysis environment and process the completed matrix:

```sh
python3 -m venv .venv-analysis
source .venv-analysis/bin/activate
python -m pip install -r requirements-analysis.txt
python scripts/analyze_phase4.py --matrix-id sfc-rerun
```

Raw attempts live under `results/sfc-rerun/conditions/`. Derived CSV/JSON tables, figures, a report, and a checksummed analysis manifest are written under `results/sfc-rerun/analysis/`. Raw JSONL records remain the authoritative packet and component event data.

## Tests

The full suite includes offline-analysis tests that import the packages in `requirements-analysis.txt`. Run it from the analysis environment created above:

```sh
source .venv-analysis/bin/activate
python -m unittest discover -s tests -v
```

Run the optional integration layers when their prerequisites are available:

```sh
RUN_HOST_INTEGRATION=1 python3 -m unittest tests.test_udp_chain -v
RUN_DOCKER_INTEGRATION=1 python3 -m unittest tests.test_chain_integration -v
RUN_PHASE2_INTEGRATION=1 python3 -m unittest tests.test_phase2_integration -v
RUN_PHASE3_INTEGRATION=1 python3 -m unittest tests.test_phase3_integration -v
RUN_PHASE4_INTEGRATION=1 python3 -m unittest tests.test_phase4_integration -v
```

Generated traces, run artifacts, virtual environments, and caches are excluded from Git. Keep any matrix directory together with its manifest, image archive, checksums, condition attempts, and analysis outputs.
