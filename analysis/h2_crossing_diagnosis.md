# Exploratory diagnosis: 31-second matched-flow latency

This post-collection diagnostic explains the published 958-flow descriptive subset. It does not replace the frozen primary analysis.

## What was measured

For every already-matched path-B packet, gateway-path time is measured from each gateway receipt to the destination NF's recorded arrival. NF time is measured from NF arrival through processing completion. The residual contains dispatchers, local UDP hops, NF forwarding after processing, and final receiver delivery. Packet-mean components add exactly to packet-mean end-to-end latency; the published per-flow p95 statistic is kept separate because percentiles are not additive.

## RTT-level results

| Nominal RTT (ms) | Measured floor (ms) | Expected extra S1 crossing (ms) | Observed extra B-to-A crossing (ms) | Same-direction A-to-B run gap (ms) | Observed gateway-path gap (ms) | Non-gateway gap (ms) | End-to-end mean gap (ms) | Flow-mean gap (ms) | Flow-p50 gap (ms) | Published flow-p95 gap (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0.5 | 1.841 | 0.250 | 2.344 | 3.226 | 5.570 | -5.173 | 0.397 | -1.790 | 1.401 | -14.370 |
| 2.0 | 3.692 | 1.000 | 3.778 | 3.599 | 7.378 | -2.672 | 4.705 | 4.667 | 3.111 | 12.001 |
| 5.0 | 6.889 | 2.500 | 4.290 | 2.580 | 6.870 | -4.294 | 2.576 | 1.068 | 3.677 | -10.545 |

Values are means across five seed blocks at each RTT. Positive gaps mean S1 was slower than S2.

## Diagnostic result

Across the 15 blocks, the published flow-p95 gap correlated 0.601 with the measured gateway-path gap but 0.788 with the non-gateway gap. Its correlation with measured RTT was 0.001. The mean within-seed RTT slope was -0.252 ms/ms (sample SD 5.506), while the gateway-path gap slope was 0.208 ms/ms (sample SD 0.129).

The extra S1 crossing is real and its configured cost increases with RTT, but the increment is only one one-way delay. The matched end-to-end statistic also includes independent-run NF queueing/processing and local scheduling variation. Those non-gateway differences are larger and change direction across seeds, so they mask the small monotonic crossing term in this RTT range. Per-flow p95 further emphasizes rare scheduling/queueing spikes. This supports a bounded finding of insufficient signal-to-noise and RTT range, not a claim that the second crossing has no cost.

A stronger diagnostic is that the paired per-flow p50 gap rises monotonically from 1.401 to 3.111 to 3.677 ms. Its mean within-seed slope is 0.419 ms/ms (sample SD 0.052). In contrast, the p95-driving second-highest packet is the same packet in S1 and S2 for only 5.3--9.5% of flows; even the top-two packet sets overlap in only 25.5--30.3%. This shows that the two strategies' p95 values usually come from different tail events. Across blocks, the overall p95 gap correlates more strongly with the p95 non-gateway gap (0.972) than with the p95 gateway-path gap (0.690).

Because these are post-collection diagnostics, they should be reported as an explanation of the unresolved tail-latency result, not as a replacement primary endpoint or a new confirmatory test.

## Reproduction

```text
python analysis/diagnose_h2_crossings.py
```
