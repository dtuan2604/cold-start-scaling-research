# Phase 3 Calibration

This document is generated from measured calibration state. Missing fields are
reported as unresolved; they are never replaced with illustrative values.

- Status: **accepted**
- Topology revision: `neutral-receiver-v1`
- IDS work profile: `scan-8192`
- Normal rate R: `2.45` new flows/s
- Overload rate: `7.35` new flows/s
- Burst durations: `[4.0, 8.0, 15.5, 31.0]` seconds
- Packet deadline L: `140` ms
- Verified RTTs: `[1.706584, 3.586375, 6.892375]` ms

## Trigger policy

Scaling uses the reliable scheduled burst-start event with modeled detection delay
zero. CPU samples establish overload but never trigger scaling.
The receiver is neutral: NF3-A and NF3-B deliver directly over `net_receiver`,
while the dedicated RTT probe traverses the shaped A–B gateway in both directions.

## Raw evidence

The machine-readable state records 19 calibration runs.
Each run links to its ignored raw result directory and immutable trace hash.

![Calibration CPU](calibration_cpu.svg)

![Calibration queue growth](calibration_queue.svg)

## Capacity validation

| Strategy | Seed | Flows/s | IDS A (% quota) | IDS B (% quota) | Final IDS A queue | Final IDS B queue | Replay p99 (ms) | Allowed delivery | Correct and on time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S0 | 21001 | 2.45 | 58.42 | — | 0.17 | — | 2.11 | 100.00% | — |
| S0 | 21002 | 2.45 | 62.89 | — | 0.52 | — | 3.05 | 100.00% | — |
| S0 | 21003 | 2.45 | 60.95 | — | 0.20 | — | 4.03 | 100.00% | — |
| S0 | 21001 | 7.35 | 95.59 | — | 5.52 | — | 2.40 | 100.00% | 52.51% |
| S0 | 21002 | 7.35 | 99.79 | — | 144.90 | — | 2.38 | 100.00% | 16.40% |
| S0 | 21003 | 7.35 | 91.84 | — | 5.41 | — | 2.90 | 100.00% | 52.99% |
| S1 | 21001 | 7.35 | 75.26 | 65.81 | 0.69 | 0.56 | 2.36 | 100.00% | 98.53% |
| S1 | 21002 | 7.35 | 79.24 | 68.18 | 0.74 | 1.56 | 2.37 | 100.00% | 98.21% |
| S1 | 21003 | 7.35 | 71.02 | 63.78 | 0.60 | 0.26 | 2.53 | 100.00% | 100.00% |

## Cold-start readiness

- S1 trigger-to-steering seconds: 6.326, 6.913, 6.949, 6.291, 6.726
- S2 trigger-to-steering seconds: 7.689, 7.485, 7.722, 7.649, 7.595

## Deadline and RTT

Baseline correct and on time: 99.88%.
RTT values are measured propagation floors at targets [0.5, 2.0, 5.0] ms.
S0 application gateway forwards across all baseline runs: 0.

Verified current frozen traces: 20.
The manifest list in calibration state is authoritative; older generated trace
files from superseded topology revisions are not Phase 4 inputs.

## Superseded evidence

superseded calibration revision: the receiver moved from Server B to a neutral egress network, changing path-sensitive deadline, readiness, RTT, and gateway measurements.
