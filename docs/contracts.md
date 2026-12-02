# SFC Service Contracts — Frozen Through Phase 4 Runner Interfaces

**Status:** Packet and NF contracts are frozen as version 1. Dispatcher, link-gateway,
cold-start controller, logical A/B placement, neutral receiver egress, Phase 2
functional-sender contracts, Phase 3 trace/replay/calibration schemas, and the Phase 4
execution/artifact contract are frozen below. Receiver-anchored Phase 3 path
measurements are superseded; Phase 4 accepts only calibration revision 7 on topology
`neutral-receiver-v1`.

## Scope

The Phase 1 system processes synthetic application-level UDP datagrams through:

`sender → nf1_a firewall → nf2_a IDS → nf3_a monitor → receiver`

The logical five-tuple is metadata inside the application datagram; it need not match
the physical UDP socket tuple. The chain is not a production firewall, conntrack
implementation, or wire-speed IDS. Each NF owns an independent in-process state table.
Fresh processes/containers are the reset mechanism.

## Protocol version 1

One UDP datagram is one application packet and is exactly 512 bytes:

1. Two-byte unsigned network-byte-order JSON-header length.
2. Compact UTF-8 JSON header, at most 382 bytes.
3. Zero to 128 bytes of meaningful payload.
4. Zero padding through byte 512.

The decoder rejects a datagram unless its total size is 512, its header is valid UTF-8
JSON with exactly the listed fields and no duplicate keys, its values pass validation,
the declared payload fits, and every padding byte is zero.

| Field | Type and validation | Mutability |
|---|---|---|
| `v` | Integer `1` | Immutable |
| `run_id` | Non-empty string, maximum 64 characters | Immutable |
| `packet_id` | Nonnegative integer, unique within a run | Immutable |
| `flow_id` | Non-empty string, maximum 64 characters | Immutable |
| `flow_seq` | Nonnegative integer | Immutable |
| `flow_birth_ns` | Nonnegative generator monotonic nanoseconds | Immutable |
| `send_ns` | Nonnegative generator monotonic nanoseconds | Immutable |
| `src_ip`, `dst_ip` | Valid IPv4 or IPv6 text | Immutable |
| `src_port`, `dst_port` | Integer 1–65535 | Immutable |
| `protocol` | Literal `UDP` | Immutable |
| `category` | `NORMAL`, `SUSPICIOUS`, or `BLOCKED` | Immutable ground truth |
| `payload_size` | Integer 0–128 matching meaningful payload length | Immutable |
| `route_target` | Non-empty string, maximum 128 characters | Mutable by a forwarding hop |

`category` is never used for a firewall or IDS decision. Firewall decisions use the
logical five-tuple; IDS decisions inspect meaningful payload bytes. Forwarders preserve
all immutable fields and payload bytes. A service drops a packet whose `route_target`
does not equal its `INSTANCE_ID`.

Within each NF, `flow_id` is bound to the first packet's logical five-tuple. Reuse of
that ID with different identity fields is logged as `flow_identity_mismatch` and
dropped. A malformed frame is logged when possible and dropped without terminating the
process.

## Common runtime contract

Each NF listens on UDP `DATA_PORT=9000` and serves HTTP
`GET /healthz` on `HEALTH_PORT=8081`. Readiness requires the UDP socket to be bound and
the single processing worker and buffered log writer to be alive. The response includes
instance/run identity, Linux monotonic nanoseconds, queue depths, and decode,
processing, queue-overflow, and log-drop counters. Any other path returns 404.

Common environment variables:

| Variable | Default | Meaning |
|---|---:|---|
| `INSTANCE_ID` | Service name | Required route target and log identity |
| `RUN_ID` | `phase1` | Run identity |
| `DATA_PORT` | `9000` | UDP data port |
| `HEALTH_PORT` | `8081` | NF HTTP health port |
| `NEXT_SERVICE` | Required | Physical `host:port`; host is the next `route_target` |
| `NEXT_SERVICE_NAME` | Host from `NEXT_SERVICE` | Logical next `route_target`; permits test endpoints sharing one host |
| `UPSTREAM_SERVICE` | `unknown` | Informational expected upstream identity |
| `LOG_PATH` | `/results/<service>.jsonl` | Structured event output |
| `QUEUE_MAX` | `1024` | Bounded processing queue |
| `LOG_QUEUE_MAX` | `8192` | Bounded logging queue |
| `FLOW_IDLE_TTL_SEC` | `15` | Positive inactivity timeout |
| `SERVER_SIDE` | `A` | Logical placement label; Phase 1 uses only A |

The receive loop validates frames and places valid packets on one bounded queue. One
worker preserves enqueue order. Queue overflow drops the packet, increments
`queue_overflow_drops`, and attempts a `packet_dropped` log record. The logging thread
writes buffered JSONL. Log-queue overflow increments `log_records_dropped`, exposes it
through health, and emits a `log_records_dropped` summary when queue space returns.

Flow state timestamps use packet arrival monotonic nanoseconds. Backlogged processing
does not create false expiry: a state is removed only after 15 seconds between packet
arrivals or by periodic cleanup when the flow has no queued packets. SIGTERM/SIGINT
stops intake, allows up to five seconds to drain, then flushes logs.

All event records include `event_version`, `event`, `service`, `instance_id`, `run_id`,
`packet_id`, `flow_id`, and `mono_ns` where applicable. Packet events additionally
record arrival/processing timestamps, queue depth, action/reason, and service-specific
state. Important event names are `packet_arrived`, `processing_started`,
`processing_completed`, `packet_forwarded`, `packet_dropped`, `packet_decode_failed`,
`ids_alert`, `flow_states_expired`, `service_started`, and `service_stopped`.

## NF1 firewall

Configuration adds `DENY_SOURCE_IPS` (comma-separated IP strings) and
`DENY_DST_PORTS` (comma-separated ports, default `23`). For a new flow, ordered rules
are source deny, destination-port deny, then default allow. State is:

`flow_id → {identity, action, matched_rule, first_seen_ns, last_seen_ns}`

An existing flow reuses its cached decision. `ALLOW` sets `route_target` to
`NEXT_SERVICE_NAME` (or the host part of `NEXT_SERVICE` when omitted) and forwards.
`BLOCK` is a successful policy outcome and never reaches NF2.

## NF2 IDS

Configuration adds semicolon-delimited UTF-8 `SIGNATURE_SET` (default
`MALWARE_TEST`) and positive `ALERT_THRESHOLD` (default `5`). State is:

`flow_id → {identity, packet_count, byte_count, signature_match_count,
alert_triggered, first_seen_ns, last_seen_ns}`

`byte_count` sums meaningful payload bytes. A packet contributes one match when any
configured signature occurs in its payload, regardless of how many signatures or
occurrences match. The threshold transition emits exactly one `ids_alert`; later
matching packets do not emit duplicates. Every valid inspected packet is forwarded.

## NF3 monitor and receiver

Monitor state is:

`flow_id → {identity, packet_count, byte_count, first_seen_ns, last_seen_ns}`

It counts meaningful payload bytes and forwards every valid packet to `receiver`.
The receiver has only a UDP endpoint. In the two-server topology it is independent of
A/B on `net_receiver`, which both NF3 instances join for direct final delivery. It logs
receive time, physical source endpoint, immutable timing metadata, category, payload
size and SHA-256, route target, and duplicate status. It
drops malformed or wrongly routed datagrams. It does not infer correctness; tests join
its records with upstream NF records by packet ID.

## Clock and correctness limits

Durations inside a process use `time.monotonic_ns()`. Linux container monotonic values
may be compared across Phase 1 containers only after the included in-container
round-trip probe confirms each service timestamp falls within the probe's request
window. Host macOS monotonic values must not be subtracted from container values.

Phase 1 acceptance requires three distinct, independently restartable NF containers;
correct allow/block behavior; one IDS alert at the configured threshold; exact monitor
counts; preserved IDs, birth metadata, and payload; no unexpected duplicates; and zero
unexplained queue/log drops in the smoke workload.

## Phase 2 topology and routing

`net_a` and `net_b` use distinct Docker bridge subnets. The sender, ingress dispatcher,
NF1-A, IDS dispatcher and NF2-A attach only to `net_a`; B replicas use only `net_b`
except NF3-B. `net_receiver` is an output-only neutral bridge containing the receiver,
NF3-A and NF3-B. NF3-A joins `net_a` plus `net_receiver`; NF3-B joins `net_b` plus
`net_receiver`. The receiver joins only `net_receiver`. `link_gateway` is the only
container joining `net_a` and `net_b`; no service may use `net_receiver` as A↔B transit.

The original path is:

`sender → ingress_dispatcher → nf1_a → ids_dispatcher → nf2_a → nf3_a → receiver`

S1 offloads allowed eligible flows through:

`nf1_a → ids_dispatcher → gateway → nf2_b → gateway → nf3_a → receiver`

S2 offloads eligible flows through:

`ingress_dispatcher → gateway → nf1_b → nf2_b → nf3_b → receiver`

The resulting A↔B crossing counts are zero for S0/non-offloaded paths, two for S1
offloaded allowed paths, and one for S2 offloaded paths. Published localhost HTTP ports
are control/health endpoints, not data-plane routes.

## Stateful dispatcher

One `sfc-dispatcher` image runs as `ingress_dispatcher` or `ids_dispatcher`. It uses the
same fixed-size UDP packet contract, bounded queue, buffered JSONL logging and 15-second
idle expiry as the NFs.

`POST /policy` accepts exactly:

```json
{"request_id":"run-role-action","mode":"S1","enabled":true,"offload_fraction":0.5,"assignment_seed":20261115}
```

The request ID is idempotent. Reusing it with different content returns HTTP 409. Mode
cannot change while mappings exist. Fraction must be at least zero and less than one;
the functional default is 0.5. The response includes role, policy version, mapping
count and the dispatcher's local `enabled_at_mono_ns`.

For a first-seen flow, a dispatcher stores identity, path, destination, assignment and
birth timestamps, last seen, and policy version. A flow is eligible for B only when its
immutable birth timestamp is strictly after activation and the role/mode pair is
`ingress/S2` or `ids/S1`. Selection is:

`uint64_be(SHA256(str(seed) + ":" + flow_id)[0:8]) < floor(fraction × 2^64)`

Existing mappings remain sticky after enable/disable changes. Ingress chooses
`nf1_a/nf1_b`; IDS chooses `nf2_a/nf2_b`. A destinations are delivered locally. B
destinations retain their logical route target but are physically sent to the A-side
gateway port.

## Link gateway

The gateway listens on UDP 9000 for A-side input and UDP 9001 for B-side input. It
checks that the physical source address belongs to the corresponding configured subnet,
decodes the packet, and resolves `route_target` through a static cross-side route table.
Unknown targets, same-side destinations, malformed packets and source-side mismatches
are dropped and logged. The gateway never changes packet metadata or payload.
`receiver` is deliberately absent from the route table; a receiver-targeted packet at
the gateway is rejected as unknown.

Before readiness it maps Docker interfaces to A/B subnets and applies a root `tc netem`
qdisc with the configured one-way delay to each egress interface. It records the actual
`tc qdisc show` output, then drops to UID/GID 10001. Only this container receives
`NET_ADMIN`; it is not privileged and has no Docker socket.

Each forward record contains packet/flow IDs, source/destination sides, physical target,
bytes, receive/forward timestamps and configured delay. Exact crossing counts are part
of correctness: original/non-offloaded paths have zero; S1 offloaded allowed paths have
two; S2 offloaded allowed paths have one. NF3→receiver records must not appear here.

## Phase 2 functional sender and controller

The low-rate `phase2_sender` is a functional acceptance utility, not the Phase 3
generator. It is attached only to A and exposes localhost-mapped HTTP control:

- `GET /healthz` — readiness and run identity.
- `POST /start` — begin one deterministic S0/S1/S2 smoke schedule.
- `GET /events?after=N` and `POST /ack` — reliable acknowledged burst/run events.
- `POST /probe` — send a reserved packet directly to the A-side gateway.
- `POST /steering-ready` — release post-readiness test flows.

The sender emits pre-trigger flows, immutable pre-activation/delayed flows, and a fixed
post-ready mix. Event acknowledgement and probe control do not run on the UDP pacing
path. Per-packet logs record actual Linux monotonic send time, birth, sequence, category,
payload bytes and phase.

The host controller invokes Docker Compose and localhost control APIs; it is never a
Docker-socket container. It preflights cached images, resets the project, launches the
baseline, acknowledges the burst, starts no replica/S1 NF2-B/S2 NF1-B+NF2-B+NF3-B,
records running and healthy milestones, requires five successful functional probes,
then enables steering. Images are built outside timed runs. S1 configures NF2-B to the
B-side gateway with logical destination NF3-A; S2 configures NF2-B locally to NF3-B.

After sending, the controller disables new B assignments, drains, writes controller
JSONL and `summary.json`, and performs profile-aware cleanup in `finally`. Summary data
includes baseline-absent and cold-started replica IDs, image IDs, network attachments,
host-clock milestones, container-local policy timestamps, seed, fraction and delay.
Host and Linux-container monotonic clocks are never subtracted from one another.

## Phase 3 IDS work profile

`CPU_WORK_PROFILE` is `off` by default or `scan-N`, where `N` is a power of two from
1 through 16384. The Phase 3 pilot considers 1024, 2048, 4096, 8192 and 16384. NF2-A
and NF2-B must use the same frozen value in a measured run.

The IDS constructs `N` deterministic non-semantic byte patterns and checks every one
against every payload without early exit. The original `SIGNATURE_SET` is still the
only source of alerts. This is real packet-processing work, not a sleep or a synthetic
CPU reading. `processing_completed` records `work_rule_count`. The selected profile is
frozen before measuring R.

## Phase 3 immutable trace

The trace is UTF-8 JSONL with one canonical, compact, key-sorted record per offered
packet. Records are ordered by `scheduled_offset_ns`, flow ID and flow sequence and
contain exactly:

`trace_version, packet_id, flow_id, flow_seq, scheduled_offset_ns,
flow_birth_offset_ns, src_ip, dst_ip, src_port, dst_port, protocol, category,
birth_phase, send_phase, payload_b64`.

Offsets are nonnegative nanoseconds relative to a replay-local monotonic anchor.
Replay substitutes the run ID, absolute `flow_birth_ns`, actual `send_ns`, and initial
`route_target=ingress_dispatcher`; these are the only run-local differences. Each
meaningful payload is 128 bytes and the shared codec still produces a 512-byte UDP
datagram. Trace version 1 uses one-way UDP flows with 20 packets at 100 ms intervals,
seeded exponential new-flow arrivals, and nominal 85/10/5 normal/suspicious/blocked
categories. Suspicious payloads contain `MALWARE_TEST`; blocked flows use destination
port 23. Categories remain ground truth and never drive NF decisions.

The JSON manifest records schema/config, seed, phase boundaries, flow and packet
counts, payload/datagram sizes, last scheduled offset, expected firewall blocks, IDS
inspections/matches/alerts, monitor forwards and receiver deliveries. `trace_sha256`
is the SHA-256 of the exact JSONL bytes. Replay rejects a schema, hash, count, codec,
payload-size, ordering, or metadata mismatch.

## Phase 3 replay service

`phase3_replay` runs on `net_a`, reads a trace mount as read-only, and exposes the
same localhost-only control shape used by the Phase 2 sender:

- `GET /healthz` returns run/trace identity and replay state.
- `POST /start` accepts a JSON object and starts exactly once.
- `GET /events?after=N` returns durable ordered events.
- `POST /ack` accepts exactly an integer `sequence` and acknowledges that event.

The sender uses monotonic absolute deadlines and coarse sleeps followed by an adaptive
final spin equal to 10% of the next planned packet interval, bounded from 0.5 to 2 ms.
It never waits for downstream readiness, loss, or queue state. It emits `burst_start` at the manifest boundary with
`trigger_policy=scheduled_ideal` and `detection_delay_ns=0`; controller receipt and
command times are separate measurements. It logs scheduled/actual time, signed error,
positive lateness, flow/category/phase, and result for every attempted packet. A run
passes replay fidelity only with zero send errors, p99 positive lateness at most 5 ms,
and at least 99% of attempts within 10 ms.

Environment adds `TRACE_FILE`, `TRACE_MANIFEST`, `INGRESS_SERVICE`, `CONTROL_PORT`,
and the existing run/log variables. The trace directory is mounted read-only and no
Docker socket is exposed to the service.

## Phase 3 calibration state

The host-only `scripts/calibrate.py` stages are `preflight`, `rate`, `overload`,
`readiness`, `deadline`, `freeze`, `report`, and `all`. Raw results remain under
`results/phase3-calibration/` by default. Frozen generated schedules remain under
ignored `data/generated/`. The host sampler targets one-second intervals between
container resource readings. Docker command latency can lengthen the interval.

R requires NF2 CPU at 55–65% of its quota, queue growth and final-window mean no
more than five packets, zero overflow, replay fidelity, and infrastructure headroom for seeds
21001–21003. Initial overload factors are 1.5, 1.75, 2, 2.25 and 2.5 times R; when
the maximum straddles the measured overload boundary, the search may continue in
0.25R increments rather than falsely accepting it. The selected factor must saturate
one IDS but leave a prewarmed 50/50 NF2-A/NF2-B split
stable across all three seeds. A single IDS meets the overload gate at 90% or more
of quota with sustained backlog or at least 1% of offered packets missing their
correct on-time outcome. Readiness uses five S1 and five S2 cold-start pilots;
four durations derive from 0.5/1/2/4 times the maximum observed readiness. Deadline L
is 1.5 times pooled neutral-path baseline p99 latency, rounded up to 10 ms, and must
retain at least 99% baseline on-time service. Repeating S0 at configured A–B delays is
a negative control: its zero-crossing receiver path must remain unaffected. Only then may five traces for
each duration (seeds 31001–31005) be frozen and Phase 3 marked accepted.
The RTT verification uses a dedicated B-side echo service and serialized UDP probes
traversing both shaped gateway directions; the neutral receiver is not the echo endpoint.
The report labels the minimum observed RTT per setting as the propagation floor and
preserves the full sample set in raw results.

## Phase 4 execution and artifact contract

`scripts/run_matrix.py` has six commands: `prepare`, `pilot`, `run`, `status`,
`retry`, and `restore-images`. Matrix IDs contain only lowercase letters, digits, and
hyphens. A matrix is
single-writer protected by an advisory lock. `prepare` refuses to overwrite a nonempty
matrix directory and freezes:

- calibration-state hash/revision/topology and each trace/manifest SHA-256;
- a content hash of tracked and nonignored untracked source, Git commit/status/diff hash;
- Docker image IDs, Docker/Compose/host details, and initial free disk;
- matrix seed 20261117, assignment seed 20261115, 50% offload, 0.5-CPU NF quota;
- 60 randomly ordered trace/RTT blocks, each containing randomly ordered S0/S1/S2,
  for 180 unique conditions.

Preparation also exports all six tagged images to `prepared-images.tar`, writes a
sidecar SHA-256 file, and records archive path, size, checksum and the complete
tag-to-image-ID map in `matrix_manifest.json`. Matrix preparation disables default
BuildKit provenance attestations so a cached build does not acquire a fresh top-level
manifest solely from attestation metadata. Archive creation is part of the
preflight: an empty or failed export prevents a usable matrix from being written.
`restore-images` verifies the saved size and checksum before loading, then requires
the loaded tag-to-ID map to exactly equal the frozen manifest. The Dockerfiles pin
the `python:3.13-slim` base digest, but the saved archive is the authoritative
disaster-recovery artifact because other build inputs can still change.

The runner rejects source, image, trace, or trace-manifest drift after preparation.
Missing or changed images must be recovered from the matrix archive; they must not be
silently rebuilt during a partially completed campaign.
Images are built before timing. The mandatory pilot uses duration 4 seconds, seed
31001 and nominal RTT 2 ms for all strategies. It must pass the same validity checks
as the main runs and derives a conservative disk requirement before `run` is allowed.

One trial resets its Compose project, verifies no B replica exists, validates network
attachments and a common Linux boot/time namespace, measures 20 A↔B RTT samples, and
starts resource sampling with a one-second target interval. Replay then begins open-loop. At the replay's
scheduled burst-onset event the host issues no replica start for S0, starts only
`nf2_b` for S1, or starts `nf1_b`/`nf2_b`/`nf3_b` for S2. A scaled path becomes
eligible only after container health, five successful direct path probes, and policy
enablement. The controller disables new B assignments after replay, waits for three
consecutive empty-queue polls, samples final resources, then cleans up. The Docker
socket is used only by the host runner and is never mounted into a container.

Each RTT probe must return 20 positive samples. Its propagation floor must remain
within `max(2 ms, nominal_target/2)` of the corresponding revision-7 calibrated floor;
larger drift invalidates the attempt rather than silently mixing a changed link regime
into the matrix. All samples and the calculated drift/tolerance remain in the artifact.

Every attempt has a new `attempt-NN` directory; previous attempts are never
overwritten. Interruption can resume automatically in a new attempt. A failed or
invalid attempt stops execution and requires `retry` with an explicit reason. Main
execution is resumable by paired block and supports `--max-blocks` for bounded runs.

Raw logs remain compact buffered JSONL and use the service schemas already frozen in
this document. Each completed attempt additionally contains:

- `manifest.json`: condition, trace, calibration, fixed policy, source and image IDs;
- `rtt_probe.json`, `topology_baseline.json`, optional `topology_scaled.json`, and
  `container_metadata.json`;
- `resources.jsonl`: host monotonic sample time, service/side/container, raw CPU,
  NF CPU percentage of quota when a quota exists, current memory, network/block I/O
  and PIDs. Lightweight periodic records set `cgroup_sample=false`; explicit baseline,
  replica-start and final milestones set it true and include cumulative CPU seconds and
  peak memory. Every participating container requires at least two complete cgroup
  milestones. Infrastructure has no invented CPU quota;
- `correctness.jsonl`: exactly one row per offered trace packet with expected/observed
  path instances and crossings, correct outcome, deadline result, latency, duplication
  and structural errors;
- `validation.json`, `summary.json`, final `run_state.json`, `artifacts.sha256`, and a
  `COMPLETE` or `INVALID` marker.

Run validity requires replay fidelity, exact trace send count, no dropped log records,
no gateway drops/receiver routes, no unexpected non-IDS queue or processing drops,
correct flow affinity/NF order/instances/crossings, correct alert records relative to
the packets actually processed by NF2, consistent NF3 per-flow counters, and complete
resource counters. Missing correct outcomes caused by IDS overload remain measured
service failures in the packet ledger; they are not automatically instrumentation
invalidations. Raw JSONL is authoritative. CSV tables, cross-run statistics and plots
will be generated only after the calibrated matrix has been executed.
