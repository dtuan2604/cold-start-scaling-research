"""Measured Phase 3 calibration workflow.

The script never invents a calibration result: selection functions require raw run
summaries satisfying the declared thresholds, and state is only frozen after every
required diagnostic has passed.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import asdict, dataclass, field
import json
import math
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterable
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from controller.resource_sampler import ResourceSampler
from controller.run_one import Phase2Controller, http_json
from traffic.replay import percentile
from traffic.trace import TraceConfig, generate_trace, load_trace, write_trace

CALIBRATION_SEEDS = (21001, 21002, 21003)
TRACE_SEEDS = (31001, 31002, 31003, 31004, 31005)
WORK_PROFILES = ("scan-1024", "scan-2048", "scan-4096", "scan-8192", "scan-16384")
OVERLOAD_FACTORS = (1.5, 1.75, 2.0, 2.25, 2.5, 2.75, 3.0, 3.25)
CALIBRATION_STATE_REVISION = 7
CALIBRATION_TOPOLOGY = "neutral-receiver-v1"
CALIBRATION_SERVICES = (
    "receiver",
    "link_gateway",
    "phase3_replay",
    "ingress_dispatcher",
    "ids_dispatcher",
    "nf1_a",
    "nf2_a",
    "nf3_a",
)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def mean(values: Iterable[float]) -> float:
    materialized = list(values)
    return statistics.fmean(materialized) if materialized else 0.0


def queue_growth(depths: list[tuple[int, int]], window_ns: int = 5_000_000_000) -> float:
    return queue_window_stats(depths, window_ns)[0]


def queue_window_stats(
    depths: list[tuple[int, int]], window_ns: int = 5_000_000_000
) -> tuple[float, float, float, int]:
    if not depths:
        return 0.0, 0.0, 0.0, 0
    start = depths[0][0]
    end = depths[-1][0]
    first_mean = mean(depth for timestamp, depth in depths if timestamp <= start + window_ns)
    final_mean = mean(depth for timestamp, depth in depths if timestamp >= end - window_ns)
    return final_mean - first_mean, first_mean, final_mean, max(depth for _, depth in depths)


def is_replay_faithful(run: dict[str, Any]) -> bool:
    return (
        run.get("send_error_count", 1) == 0
        and run.get("replay_complete", False)
        and run.get("overload_sent_packets", 0) > 0
        and run.get("replay_p99_lateness_ns", 10_000_001) <= 5_000_000
        and run.get("replay_within_10ms_fraction", 0.0) >= 0.99
    )


def is_stable_normal_run(run: dict[str, Any]) -> bool:
    return (
        55.0 <= run.get("nf2_cpu_percent_of_quota", 0.0) <= 65.0
        and run.get("nf2_queue_growth", math.inf) <= 5.0
        and run.get("nf2_final_queue_mean", math.inf) <= 5.0
        and run.get("nf2_queue_overflow_drops", 1) == 0
        and run.get("nf1_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("nf3_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("gateway_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("replay_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("allowed_delivery_fraction", 0.0) >= 0.99
        and is_replay_faithful(run)
    )


def select_normal_rate(runs: list[dict[str, Any]], seeds: tuple[int, ...] = CALIBRATION_SEEDS) -> float:
    grouped: dict[float, list[dict[str, Any]]] = defaultdict(list)
    for run in runs:
        grouped[float(run["offered_flow_rate"])].append(run)
    valid = []
    for rate, rate_runs in grouped.items():
        observed = {int(run["seed"]) for run in rate_runs if is_stable_normal_run(run)}
        if observed == set(seeds):
            valid.append(rate)
    if not valid:
        raise ValueError("no rate passed the normal-load criteria for every calibration seed")
    return max(valid)


def is_single_ids_overload(run: dict[str, Any]) -> bool:
    on_time = run.get("on_time_fraction")
    return (
        run.get("nf2_cpu_percent_of_quota", 0.0) >= 90.0
        and (
            run.get("nf2_queue_growth", 0.0) > 5.0
            or run.get("nf2_final_queue_mean", 0.0) > 5.0
            or (on_time is not None and on_time < 0.99)
        )
        and run.get("nf1_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("nf3_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("gateway_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("replay_cpu_percent_of_quota", 100.0) < 80.0
        and is_replay_faithful(run)
    )


def is_dual_ids_stable(run: dict[str, Any]) -> bool:
    return (
        run.get("nf2_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("nf2_b_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("nf2_queue_growth", math.inf) <= 5.0
        and run.get("nf2_b_queue_growth", math.inf) <= 5.0
        and run.get("nf2_final_queue_mean", math.inf) <= 5.0
        and run.get("nf2_b_final_queue_mean", math.inf) <= 5.0
        and run.get("nf2_queue_overflow_drops", 1) == 0
        and run.get("nf2_b_queue_overflow_drops", 1) == 0
        and run.get("allowed_delivery_fraction", 0.0) >= 0.99
        and run.get("nf1_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("nf3_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("gateway_cpu_percent_of_quota", 100.0) < 80.0
        and run.get("replay_cpu_percent_of_quota", 100.0) < 80.0
        and is_replay_faithful(run)
    )


def select_overload_rate(
    single_runs: list[dict[str, Any]], dual_runs: list[dict[str, Any]], seeds: tuple[int, ...] = CALIBRATION_SEEDS
) -> float:
    rates = sorted({float(run["offered_flow_rate"]) for run in single_runs})
    for rate in rates:
        single = [run for run in single_runs if float(run["offered_flow_rate"]) == rate]
        dual = [run for run in dual_runs if float(run["offered_flow_rate"]) == rate]
        single_pass = {int(run["seed"]) for run in single if is_single_ids_overload(run)}
        dual_pass = {int(run["seed"]) for run in dual if is_dual_ids_stable(run)}
        if single_pass == set(seeds) and dual_pass == set(seeds):
            return rate
    raise ValueError("no overload rate isolated NF2 while leaving two IDS instances stable")


def choose_durations(readiness_seconds: Iterable[float]) -> list[float]:
    values = list(readiness_seconds)
    if not values or any(value <= 0 for value in values):
        raise ValueError("positive readiness measurements are required")
    maximum = max(values)
    result: list[float] = []
    for multiplier in (0.5, 1.0, 2.0, 4.0):
        value = max(0.5, math.ceil(maximum * multiplier * 2) / 2)
        if result and value <= result[-1]:
            value = result[-1] + 0.5
        result.append(value)
    return result


def choose_deadline_ms(latencies_ns: Iterable[int]) -> int:
    values = list(latencies_ns)
    if not values or any(value < 0 for value in values):
        raise ValueError("nonnegative baseline latency measurements are required")
    raw_ms = 1.5 * percentile(values, 0.99) / 1_000_000
    return max(10, math.ceil(raw_ms / 10) * 10)


def summarize_run(
    directory: Path,
    manifest: dict[str, Any],
    *,
    offered_flow_rate: float,
    seed: int,
    cpu_quota: float,
    strategy: str,
    deadline_ms: int | None = None,
    measurement_host_start_ns: int | None = None,
    measurement_host_end_ns: int | None = None,
) -> dict[str, Any]:
    replay = read_jsonl(directory / "replay.jsonl")
    resources = read_jsonl(directory / "resources.jsonl")
    receiver = read_jsonl(directory / "receiver.jsonl")
    burst_start = int(manifest["phase_boundaries_ns"]["burst_start"])
    recovery_start = int(manifest["phase_boundaries_ns"]["recovery_start"])
    replay_start = next((record for record in replay if record.get("event") == "replay_started"), None)
    if replay_start is None:
        raise ValueError("replay log is missing replay_started")
    anchor_ns = int(replay_start["anchor_ns"])
    linux_start = anchor_ns + burst_start
    linux_end = anchor_ns + recovery_start
    if measurement_host_start_ns is None or measurement_host_end_ns is None:
        controller_records = read_jsonl(directory / "controller.jsonl")
        host_event = next(
            (
                record
                for record in controller_records
                if record.get("event") == "sender_event"
                and record.get("sender_event", {}).get("event") == "replay_started"
            ),
            None,
        )
        if host_event is not None:
            host_anchor = int(host_event["host_mono_ns"]) + int(
                host_event["sender_event"]["start_delay_ns"]
            )
            measurement_host_start_ns = host_anchor + burst_start
            measurement_host_end_ns = host_anchor + recovery_start
    sent = [
        record
        for record in replay
        if record.get("event") == "packet_sent" and record.get("send_phase") == "overload"
    ]
    send_failures = [record for record in replay if record.get("event") == "packet_send_failed"]
    completed = next((record for record in replay if record["event"] == "replay_completed"), {})
    packet_count = manifest["packet_count"]
    replay_complete = (
        completed.get("sent_count") == packet_count
        and len({record["packet_id"] for record in replay if record["event"] == "packet_sent"})
        == packet_count
    )

    cpu_by_service: dict[str, list[float]] = defaultdict(list)
    cumulative_by_service: dict[str, list[tuple[int, float]]] = defaultdict(list)
    for record in resources:
        host_ns = int(record.get("host_mono_ns", 0))
        in_host_window = (
            (measurement_host_start_ns is None or host_ns >= measurement_host_start_ns)
            and (measurement_host_end_ns is None or host_ns < measurement_host_end_ns)
        )
        if record.get("event") == "resource_sample" and in_host_window:
            cpu_by_service[str(record["service"])].append(float(record["cpu_percent_of_quota"]))
            cumulative = record.get("cumulative_cpu_seconds")
            if cumulative is not None:
                cumulative_by_service[str(record["service"])].append((host_ns, float(cumulative)))

    def cpu_percent(service: str) -> float:
        cumulative = cumulative_by_service.get(service, [])
        if len(cumulative) >= 2:
            elapsed_seconds = (cumulative[-1][0] - cumulative[0][0]) / 1_000_000_000
            quota = 1.0 if service in {"link_gateway", "phase3_replay"} else cpu_quota
            if elapsed_seconds > 0:
                return (cumulative[-1][1] - cumulative[0][1]) / elapsed_seconds / quota * 100
        return statistics.median(cpu_by_service.get(service, [100.0]))

    def nf_metrics(name: str) -> tuple[float, float, float, float, int, int, float]:
        records = read_jsonl(directory / f"{name}.jsonl")
        starts = [
            (int(record["mono_ns"]), int(record.get("queue_depth", 0)))
            for record in records
            if record.get("event") == "processing_started"
            and linux_start <= int(record["mono_ns"]) < linux_end
        ]
        waits = [
            int(record["processing_start_ns"]) - int(record["arrival_ns"])
            for record in records
            if record.get("event") == "processing_completed"
            and linux_start <= int(record["mono_ns"]) < linux_end
        ]
        overflow = sum(
            record.get("event") == "packet_dropped" and record.get("reason") == "queue_overflow"
            for record in records
        )
        growth, first_mean, final_mean, maximum = queue_window_stats(starts)
        return (
            cpu_percent(name),
            growth,
            first_mean,
            final_mean,
            maximum,
            overflow,
            percentile(waits, 0.95) / 1_000_000 if waits else 0.0,
        )

    nf1_cpu = cpu_percent("nf1_a")
    (
        nf2_cpu,
        nf2_growth,
        nf2_first_queue,
        nf2_final_queue,
        nf2_max_queue,
        nf2_overflow,
        nf2_p95_wait,
    ) = nf_metrics("nf2_a")
    nf3_cpu = cpu_percent("nf3_a")
    gateway_cpu = cpu_percent("link_gateway")
    replay_cpu = cpu_percent("phase3_replay")
    (
        nf2_b_cpu,
        nf2_b_growth,
        nf2_b_first_queue,
        nf2_b_final_queue,
        nf2_b_max_queue,
        nf2_b_overflow,
        nf2_b_p95_wait,
    ) = nf_metrics("nf2_b")

    sent_by_id = {int(record["packet_id"]): record for record in sent}
    window_seconds = (recovery_start - burst_start) / 1_000_000_000
    actual_offered = [
        record for record in replay
        if record["event"] == "packet_sent" and linux_start <= record["actual_send_ns"] < linux_end
    ]
    received_records = [
        record
        for record in receiver
        if record.get("event") == "packet_received" and int(record["packet_id"]) in sent_by_id
    ]
    received_by_id = {int(record["packet_id"]): record for record in received_records}
    allowed_ids = {
        packet_id for packet_id, record in sent_by_id.items() if record.get("category") != "BLOCKED"
    }
    ids_paths: dict[str, str] = {}
    if strategy == "S1":
        for record in read_jsonl(directory / "dispatcher_ids.jsonl"):
            if record["event"] == "packet_forwarded" and record["packet_id"] in allowed_ids:
                flow_id, path = record["flow_id"], record["path"]
                if ids_paths.setdefault(flow_id, path) != path:
                    raise RuntimeError(f"IDS dispatcher changed paths for flow {flow_id}")
    delivered_allowed = allowed_ids & set(received_by_id)
    if set(received_by_id) - allowed_ids or len(received_by_id) != len(received_records):
        raise ValueError("receiver log contains a blocked packet or duplicate delivery")
    blocked_ids = set(sent_by_id) - allowed_ids
    blocked_latencies = [
        record["processing_end_ns"] - sent_by_id[record["packet_id"]]["actual_send_ns"]
        for name in ("nf1_a", "nf1_b")
        for record in read_jsonl(directory / f"{name}.jsonl")
        if record["event"] == "processing_completed" and record.get("decision") == "BLOCK"
        and record["packet_id"] in blocked_ids and record["packet_id"] not in received_by_id
    ]
    latencies = [
        int(received_by_id[packet_id]["receive_ns"]) - int(sent_by_id[packet_id]["actual_send_ns"])
        for packet_id in delivered_allowed
    ]
    if any(value < 0 for value in latencies + blocked_latencies):
        raise ValueError("container monotonic-clock validation failed: negative end-to-end latency")
    on_time_fraction = None
    if deadline_ms is not None and sent_by_id:
        deadline_ns = deadline_ms * 1_000_000
        on_time_fraction = sum(
            value <= deadline_ns for value in latencies + blocked_latencies
        ) / len(sent_by_id)
    return {
        "strategy": strategy,
        "seed": seed,
        "offered_flow_rate": offered_flow_rate,
        "cpu_quota": cpu_quota,
        "nf1_cpu_percent_of_quota": nf1_cpu,
        "nf2_cpu_percent_of_quota": nf2_cpu,
        "nf2_b_cpu_percent_of_quota": nf2_b_cpu,
        "nf3_cpu_percent_of_quota": nf3_cpu,
        "gateway_cpu_percent_of_quota": gateway_cpu,
        "replay_cpu_percent_of_quota": replay_cpu,
        "nf2_queue_growth": nf2_growth,
        "nf2_b_queue_growth": nf2_b_growth,
        "nf2_first_queue_mean": nf2_first_queue,
        "nf2_final_queue_mean": nf2_final_queue,
        "nf2_max_queue_depth": nf2_max_queue,
        "nf2_b_first_queue_mean": nf2_b_first_queue,
        "nf2_b_final_queue_mean": nf2_b_final_queue,
        "nf2_b_max_queue_depth": nf2_b_max_queue,
        "nf2_queue_overflow_drops": nf2_overflow,
        "nf2_b_queue_overflow_drops": nf2_b_overflow,
        "nf2_p95_queue_wait_ms": nf2_p95_wait,
        "nf2_b_p95_queue_wait_ms": nf2_b_p95_wait,
        "send_error_count": len(send_failures),
        "replay_complete": replay_complete,
        "replay_p99_lateness_ns": completed.get("p99_lateness_ns", 10_000_001),
        "replay_within_10ms_fraction": completed.get("within_10ms_fraction", 0),
        "allowed_delivery_fraction": len(delivered_allowed) / len(allowed_ids) if allowed_ids else 1.0,
        "on_time_fraction": on_time_fraction,
        "allowed_latencies_ns": latencies,
        "blocked_latencies_ns": blocked_latencies,
        "overload_sent_packets": len(sent),
        "ids_flow_split": {path: sum(value == path for value in ids_paths.values())
                           for path in ("A", "B")} if strategy == "S1" else None,
        "ids_a_pps": sum(
            linux_start <= record["mono_ns"] < linux_end
            for record in read_jsonl(directory / "nf2_a.jsonl")
            if record["event"] == "packet_forwarded"
        ) / window_seconds if window_seconds else 0,
        "actual_packets_per_second": len(actual_offered) / window_seconds if window_seconds else 0,
        "actual_new_flows_per_second": (
            sum(record.get("flow_seq") == 0 for record in actual_offered) / window_seconds
            if window_seconds and all("flow_seq" in record for record in actual_offered) else None
        ),
    }


@dataclass(slots=True)
class CalibrationRunner:
    state_root: Path
    cpu_quota: float
    work_profile: str
    _images_built: bool = field(default=False, init=False, repr=False)

    def ensure_images(self, controller: Phase2Controller) -> None:
        if self._images_built:
            return
        controller.compose(
            "--profile",
            "phase3",
            "build",
            "receiver",
            "nf1_a",
            "nf2_a",
            "nf3_a",
        )
        self._images_built = True

    def run_candidate(
        self,
        *,
        rate: float,
        seed: int,
        strategy: str = "S0",
        one_way_delay_ms: float = 0.0,
        deadline_ms: int | None = None,
        label: str,
        normal_duration_s: float = 10.0,
        measurement_duration_s: float = 20.0,
        recovery_duration_s: float = 2.0,
        measure_rtt: bool = False,
    ) -> dict[str, Any]:
        profile_label = self.work_profile.replace("scan-", "s")
        rate_label = f"{rate:g}".replace(".", "p")
        unique = uuid4().hex[:12]
        run_id = (
            f"p3-{label[:12]}-{strategy.lower()}-{seed}-{rate_label}-{profile_label}-{unique}"
        )
        results_dir = (self.state_root / "runs" / run_id).resolve()
        trace_dir = (self.state_root / "traces" / run_id).resolve()
        results_dir.mkdir(parents=True)
        results_dir.chmod(0o777)
        trace_dir.mkdir(parents=True, exist_ok=True)
        trace_path = trace_dir / "trace.jsonl"
        manifest_path = trace_dir / "trace.manifest.json"
        packets, proposed = generate_trace(
            TraceConfig(
                seed=seed,
                normal_rate=rate,
                overload_rate=rate,
                normal_duration_s=normal_duration_s,
                burst_duration_s=measurement_duration_s,
                recovery_duration_s=recovery_duration_s,
            )
        )
        manifest = write_trace(trace_path, manifest_path, packets, proposed)
        controller = Phase2Controller(
            root=ROOT,
            strategy=strategy,
            run_id=run_id,
            results_dir=results_dir,
            delay_ms=one_way_delay_ms,
            seed=20261115,
            fraction=0.5,
        )
        controller.env.update(
            {
                "TRACE_DIR": str(trace_dir),
                "TRACE_FILE_NAME": trace_path.name,
                "TRACE_MANIFEST_NAME": manifest_path.name,
                "CPU_WORK_PROFILE": self.work_profile,
                "NF_CPU_LIMIT": str(self.cpu_quota),
            }
        )
        if strategy == "S1":
            controller.env.update(
                {
                    "NF2_B_UPSTREAM_SERVICE": "ids_dispatcher",
                    "NF2_B_NEXT_SERVICE": "link_gateway:9001",
                    "NF2_B_NEXT_SERVICE_NAME": "nf3_a",
                }
            )
        if measure_rtt:
            controller.env["CALIBRATION_PROBE_ROUTES"] = (
                ',"rtt_echo":{"endpoint":"rtt_probe_b:19000","side":"B"}'
                ',"rtt_source":{"endpoint":"phase3_replay:19000","side":"A"}'
            )
        profiles = ("--profile", "phase3", "--profile", "replicas")
        services = (
            CALIBRATION_SERVICES
            + (("nf2_b",) if strategy == "S1" else ())
            + (("rtt_probe_b",) if measure_rtt else ())
        )
        sampler: ResourceSampler | None = None
        self.ensure_images(controller)
        controller.compose(*profiles, "down", "--volumes", "--remove-orphans", check=False)
        try:
            controller.compose(*profiles, "up", "-d", *services)
            controller.wait_services(services)
            clock_domains = {
                service: controller.compose(
                    *profiles, "exec", "-T", service, "python", "-c",
                    "import os; print(open('/proc/sys/kernel/random/boot_id').read().strip(), "
                    "os.readlink('/proc/self/ns/time'))",
                ).stdout.strip()
                for service in services
            }
            if len(set(clock_domains.values())) != 1 or not all(clock_domains.values()):
                raise RuntimeError("containers do not share a Linux monotonic clock domain")
            controller.record("clock_domain_verified", domains=clock_domains)
            rtt_samples = None
            if measure_rtt:
                rtt_samples = json.loads(controller.compose(
                    *profiles, "exec", "-T", "phase3_replay", "python", "-m",
                    "traffic.rtt_probe", "measure"
                ).stdout)
            controller.policy("ingress", enabled=False, suffix="calibration")
            controller.policy("ids", enabled=strategy == "S1", suffix="calibration")
            containers = {
                service: container_id
                for service in (
                    "phase3_replay",
                    "link_gateway",
                    "nf1_a",
                    "nf2_a",
                    "nf3_a",
                    "nf2_b",
                )
                if (container_id := controller.container_id(service))
            }
            sampler = ResourceSampler(
                containers,
                results_dir / "resources.jsonl",
                cpu_quota=self.cpu_quota,
                service_cpu_quotas={"link_gateway": 1.0, "phase3_replay": 1.0},
                interval_s=1.0,
            )
            sampler.start()
            http_json(f"{controller.sender_url}/start", {})
            controller.record("calibration_replay_started", trace_sha256=manifest["trace_sha256"])
            started_event = controller.wait_sender_event("replay_started", timeout=10)
            host_anchor_ns = time.monotonic_ns() + int(started_event["start_delay_ns"])
            controller.wait_sender_event(
                "burst_start", timeout=normal_duration_s + 10
            )
            timeout = float(manifest["last_scheduled_offset_ns"]) / 1_000_000_000 + 30
            controller.wait_sender_event("run_complete", timeout=timeout)
            time.sleep(2.0)
        finally:
            try:
                if sampler is not None:
                    sampler.stop()
            finally:
                controller.compose(*profiles, "down", "--volumes", "--remove-orphans")
        summary = summarize_run(
            results_dir,
            manifest,
            offered_flow_rate=rate,
            seed=seed,
            cpu_quota=self.cpu_quota,
            strategy=strategy,
            deadline_ms=deadline_ms,
            measurement_host_start_ns=(
                host_anchor_ns + int(manifest["phase_boundaries_ns"]["burst_start"])
            ),
            measurement_host_end_ns=(
                host_anchor_ns + int(manifest["phase_boundaries_ns"]["recovery_start"])
            ),
        )
        summary.update(
            {
                "run_id": run_id,
                "results_dir": str(results_dir),
                "trace_sha256": manifest["trace_sha256"],
                "work_profile": self.work_profile,
                "one_way_delay_ms": one_way_delay_ms,
                "rtt_probe_samples_ns": rtt_samples,
            }
        )
        (results_dir / "calibration_summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return summary


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {
            "schema_version": 1,
            "calibration_state_revision": CALIBRATION_STATE_REVISION,
            "topology_revision": CALIBRATION_TOPOLOGY,
            "status": "in_progress",
            "runs": [],
        }
    value = json.loads(path.read_text(encoding="utf-8"))
    revision = value.get("calibration_state_revision")
    if revision in {5, CALIBRATION_STATE_REVISION}:
        # Reprocess summaries created before the final queue and whole-trace
        # replay checks. These revisions use the same isolated workload logs.
        candidates = value["runs"] + value.get("normal_validation", [])
        for run in candidates:
            if revision != 5 and ("replay_complete" in run or run.get("rtt_probe_samples_ns")):
                continue
            directory = Path(run["results_dir"])
            trace = path.parent / "traces" / run["run_id"] / "trace.manifest.json"
            refreshed = summarize_run(
                directory, json.loads(trace.read_text(encoding="utf-8")),
                offered_flow_rate=run["offered_flow_rate"], seed=run["seed"],
                cpu_quota=run["cpu_quota"], strategy=run["strategy"],
            )
            run.update(refreshed)
        if value.get("normal_validation"):
            select_normal_rate(value["normal_validation"])
        value["calibration_state_revision"] = CALIBRATION_STATE_REVISION
        value.setdefault("topology_revision", CALIBRATION_TOPOLOGY)
        return value
    if value.get("calibration_state_revision") != CALIBRATION_STATE_REVISION:
        topology_superseded = revision == 6
        return {
            "schema_version": 1,
            "calibration_state_revision": CALIBRATION_STATE_REVISION,
            "topology_revision": CALIBRATION_TOPOLOGY,
            "status": "in_progress",
            "runs": [],
            "superseded_state": {
                "reason": (
                    "superseded calibration revision: the receiver moved from Server B to a "
                    "neutral egress network, changing path-sensitive deadline, readiness, RTT, "
                    "and gateway measurements"
                    if topology_superseded
                    else
                    "superseded calibration revision: earlier traces could select firewall-denied "
                    "source 192.0.2.66, repeated candidates could append to one result directory, "
                    "replay used a superseded fixed final-spin pacer, or queue stability omitted "
                    "absolute final-window backlog"
                ),
                "prior_run_count": len(value.get("runs", [])),
                "prior_work_profile": value.get("work_profile"),
                "prior_normal_rate": value.get("normal_rate"),
                "prior_overload_rate": value.get("overload_rate"),
                "prior_deadline_ms": value.get("deadline_ms"),
                "prior_burst_durations_seconds": value.get("burst_durations_seconds"),
            },
        }
    return value


def save_state(path: Path, state: dict[str, Any]) -> None:
    for key in (
        "runs",
        "normal_validation",
        "overload_single_validation",
        "overload_dual_validation",
        "deadline_runs",
    ):
        for run in state.get(key, []):
            run.pop("allowed_latencies_ns", None)
            run.pop("blocked_latencies_ns", None)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
        handle.write("\n")
        temporary = Path(handle.name)
    temporary.replace(path)


def preflight() -> dict[str, Any]:
    docker = subprocess.run(
        ["docker", "info", "--format", "{{json .ServerVersion}}"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=20,
    )
    if docker.returncode:
        raise RuntimeError(f"Docker daemon unavailable: {docker.stderr.strip()}")
    compose = subprocess.run(
        ["docker", "compose", "-f", "compose.yaml", "--profile", "phase3", "config", "--quiet"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=20,
    )
    if compose.returncode:
        raise RuntimeError(f"Phase 3 Compose configuration is invalid: {compose.stderr.strip()}")
    return {
        "docker_server_version": json.loads(docker.stdout),
        "compose_config_valid": True,
        "checked_at_host_mono_ns": time.monotonic_ns(),
    }


def rate_stage(args: argparse.Namespace, state: dict[str, Any]) -> None:
    if args.candidate_rate is not None:
        profile = args.work_profile or state.get("work_profile")
        if profile is None:
            raise RuntimeError("--candidate-rate requires --work-profile or a selected profile")
        runner = CalibrationRunner(args.state.parent, args.cpu_quota, profile)
        validation = []
        for seed in CALIBRATION_SEEDS:
            run = runner.run_candidate(
                rate=args.candidate_rate, seed=seed, label="rate-candidate-validate"
            )
            validation.append(run)
            state["runs"].append(run)
            save_state(args.state, state)
        selected = select_normal_rate(validation)
        state["work_profile"] = profile
        state["normal_rate"] = selected
        state["normal_validation"] = validation
        return
    profiles = (args.work_profile,) if args.work_profile else WORK_PROFILES
    selected: tuple[str, float, list[dict[str, Any]]] | None = None
    for profile in profiles:
        runner = CalibrationRunner(args.state.parent, args.cpu_quota, profile)
        search_runs: list[dict[str, Any]] = []
        previous_rate = 0.0
        rate = 1.0
        bracket: tuple[float, float] | None = None
        while rate <= args.max_rate:
            run = runner.run_candidate(rate=rate, seed=CALIBRATION_SEEDS[0], label="rate-search")
            search_runs.append(run)
            state["runs"].append(run)
            save_state(args.state, state)
            nf2 = run["nf2_cpu_percent_of_quota"]
            others = max(
                run["nf1_cpu_percent_of_quota"],
                run["nf3_cpu_percent_of_quota"],
                run["gateway_cpu_percent_of_quota"],
            )
            if others >= 80 and nf2 < 55:
                break
            if 55 <= nf2 <= 65 and run["nf2_queue_growth"] <= 5 and is_replay_faithful(run):
                bracket = (rate, rate)
                break
            if nf2 > 65 or run["nf2_queue_growth"] > 5:
                bracket = (previous_rate or rate / 2, rate)
                break
            previous_rate = rate
            rate *= 2
        if bracket is None:
            continue
        candidate = bracket[0]
        if bracket[0] != bracket[1]:
            low, high = bracket
            for _ in range(4):
                mid = (low + high) / 2
                run = runner.run_candidate(rate=mid, seed=CALIBRATION_SEEDS[0], label="rate-refine")
                search_runs.append(run)
                state["runs"].append(run)
                save_state(args.state, state)
                if run["nf2_cpu_percent_of_quota"] < 55:
                    low = mid
                elif run["nf2_cpu_percent_of_quota"] > 65 or run["nf2_queue_growth"] > 5:
                    high = mid
                else:
                    candidate = mid
                    break
            else:
                candidate = low
        validation = [
            run
            for run in search_runs
            if run["seed"] == CALIBRATION_SEEDS[0]
            and math.isclose(run["offered_flow_rate"], candidate)
        ]
        if not validation:
            run = runner.run_candidate(
                rate=candidate, seed=CALIBRATION_SEEDS[0], label="rate-validate"
            )
            validation.append(run)
            state["runs"].append(run)
            save_state(args.state, state)
        for seed in CALIBRATION_SEEDS[1:]:
            run = runner.run_candidate(rate=candidate, seed=seed, label="rate-validate")
            validation.append(run)
            state["runs"].append(run)
            save_state(args.state, state)
        try:
            rate_value = select_normal_rate(validation)
        except ValueError:
            continue
        selected = (profile, rate_value, validation)
        break
    if selected is None:
        raise RuntimeError("no IDS work profile produced a valid three-seed normal rate")
    state["work_profile"], state["normal_rate"], state["normal_validation"] = selected


def overload_stage(args: argparse.Namespace, state: dict[str, Any]) -> None:
    if "normal_rate" not in state or "work_profile" not in state:
        raise RuntimeError("rate stage must complete before overload stage")
    runner = CalibrationRunner(args.state.parent, args.cpu_quota, state["work_profile"])
    factors = (
        (args.candidate_overload_factor,)
        if args.candidate_overload_factor is not None
        else OVERLOAD_FACTORS
    )

    def capacity_trial(rate: float, seed: int, strategy: str) -> dict[str, Any]:
        label = "overload-single" if strategy == "S0" else "overload-dual"
        for _ in range(2):
            trial = runner.run_candidate(
                rate=rate, seed=seed, strategy=strategy, label=label,
                deadline_ms=state.get("deadline_ms"),
            )
            state["runs"].append(trial)
            save_state(args.state, state)
            if is_replay_faithful(trial):
                break
        return trial

    for factor in factors:
        rate = float(state["normal_rate"]) * factor
        factor_single: list[dict[str, Any]] = []
        factor_dual: list[dict[str, Any]] = []
        for seed in CALIBRATION_SEEDS:
            run = capacity_trial(rate, seed, "S0")
            factor_single.append(run)
            if not is_single_ids_overload(run):
                break
            run = capacity_trial(rate, seed, "S1")
            factor_dual.append(run)
            if not is_dual_ids_stable(run):
                break
        if (
            len(factor_single) == len(CALIBRATION_SEEDS)
            and len(factor_dual) == len(CALIBRATION_SEEDS)
            and all(is_single_ids_overload(run) for run in factor_single)
            and all(is_dual_ids_stable(run) for run in factor_dual)
        ):
            state["overload_rate"] = rate
            state["overload_factor"] = factor
            state["overload_single_validation"] = factor_single
            state["overload_dual_validation"] = factor_dual
            return
    raise RuntimeError("none of the tested overload factors passed the three-seed capacity gate")


def readiness_stage(args: argparse.Namespace, state: dict[str, Any]) -> None:
    profile = state.get("work_profile")
    if not profile:
        raise RuntimeError("rate stage must complete before readiness")
    samples: dict[str, list[float]] = {"S1": [], "S2": []}
    runner = CalibrationRunner(args.state.parent, args.cpu_quota, profile)
    for strategy in ("S1", "S2"):
        for index in range(5):
            run_id = f"phase3-readiness-{strategy.lower()}-{index + 1}-{uuid4().hex[:8]}"
            directory = args.state.parent / "readiness" / run_id
            controller = Phase2Controller(
                root=ROOT,
                strategy=strategy,
                run_id=run_id,
                results_dir=directory,
                delay_ms=0,
                seed=20261115,
                fraction=0.5,
            )
            controller.env.update(CPU_WORK_PROFILE=profile, NF_CPU_LIMIT=str(args.cpu_quota))
            runner.ensure_images(controller)
            summary = controller.run()
            if any(summary["baseline_replica_ids"].values()):
                raise RuntimeError("readiness pilot started with a replica present")
            start = summary["milestones"]["burst_trigger"]
            ready = summary["milestones"]["steering_enabled"]
            samples[strategy].append((ready - start) / 1_000_000_000)
    state["readiness_seconds"] = samples
    state["burst_durations_seconds"] = choose_durations(samples["S1"] + samples["S2"])


def deadline_stage(args: argparse.Namespace, state: dict[str, Any]) -> None:
    if "normal_rate" not in state or "work_profile" not in state:
        raise RuntimeError("rate stage must complete before deadline stage")
    runner = CalibrationRunner(args.state.parent, args.cpu_quota, state["work_profile"])
    all_latencies: list[int] = []
    all_blocked_latencies: list[int] = []
    offered = 0
    runs: list[dict[str, Any]] = []
    if list(args.rtts) != sorted(set(args.rtts)) or min(args.rtts) < 0:
        raise ValueError("RTT targets must be distinct, nonnegative and increasing")
    for rtt_ms in args.rtts:
        for seed in CALIBRATION_SEEDS:
            saved_run = next((
                previous for previous in reversed(state["runs"])
                if previous["seed"] == seed
                and previous["offered_flow_rate"] == state["normal_rate"]
                and previous.get("one_way_delay_ms") == rtt_ms / 2
                and previous.get("rtt_probe_samples_ns")
                and previous.get("work_profile") == state["work_profile"]
                and previous.get("cpu_quota") == args.cpu_quota
                and is_replay_faithful(previous)
                and previous["allowed_delivery_fraction"] >= 0.99
            ), None)
            if saved_run is not None:
                path = Path(saved_run["results_dir"]) / "calibration_summary.json"
                run = json.loads(path.read_text(encoding="utf-8"))
            for _ in range(0 if saved_run is not None else 3):
                run = runner.run_candidate(
                    rate=state["normal_rate"],
                    seed=seed,
                    strategy="S0",
                    one_way_delay_ms=rtt_ms / 2,
                    label=f"deadline-{rtt_ms:g}".replace(".", "p"),
                    measure_rtt=True,
                )
                state["runs"].append(dict(run))
                save_state(args.state, state)
                if is_replay_faithful(run) and run["allowed_delivery_fraction"] >= 0.99:
                    break
            else:
                if saved_run is None:
                    raise RuntimeError(f"invalid baseline replay: {run['results_dir']}")
            runs.append(run)
            all_latencies.extend(run["allowed_latencies_ns"])
            all_blocked_latencies.extend(run["blocked_latencies_ns"])
            offered += run["overload_sent_packets"]
    deadline_ms = choose_deadline_ms(all_latencies)
    baseline_on_time = sum(
        value <= deadline_ms * 1_000_000 for value in all_latencies + all_blocked_latencies
    ) / offered
    if baseline_on_time < 0.99:
        raise RuntimeError("baseline-derived deadline does not provide 99% on-time service")
    floors_ms = [
        min(min(run["rtt_probe_samples_ns"]) for run in runs if run["one_way_delay_ms"] == rtt / 2)
        / 1_000_000 for rtt in args.rtts
    ]
    if not all(a < b for a, b in zip(floors_ms, floors_ms[1:])):
        raise RuntimeError(f"RTT probe floors were not ordered: {floors_ms}")
    application_gateway_forwards = sum(
        record.get("event") == "packet_forwarded" and record.get("flow_id") != "__rtt__"
        for run in runs
        for record in read_jsonl(Path(run["results_dir"]) / "link_gateway.jsonl")
    )
    if application_gateway_forwards:
        raise RuntimeError(
            f"neutral S0 baseline unexpectedly used gateway {application_gateway_forwards} times"
        )
    state["target_rtts_ms"] = list(args.rtts)
    state["verified_rtts_ms"] = floors_ms
    state["deadline_ms"] = deadline_ms
    state["deadline_baseline_on_time_fraction"] = baseline_on_time
    state["neutral_s0_gateway_forwards"] = application_gateway_forwards
    state["deadline_runs"] = runs
    for key in ("overload_single_validation", "overload_dual_validation"):
        for previous in state.get(key, []):
            manifest_path = (
                args.state.parent / "traces" / previous["run_id"] / "trace.manifest.json"
            )
            refreshed = summarize_run(
                Path(previous["results_dir"]),
                json.loads(manifest_path.read_text(encoding="utf-8")),
                offered_flow_rate=previous["offered_flow_rate"],
                seed=previous["seed"],
                cpu_quota=previous["cpu_quota"],
                strategy=previous["strategy"],
                deadline_ms=deadline_ms,
            )
            previous.update(refreshed)


def freeze_stage(args: argparse.Namespace, state: dict[str, Any]) -> None:
    required = ("normal_rate", "overload_rate", "burst_durations_seconds", "deadline_ms")
    missing = [name for name in required if name not in state]
    if missing:
        raise RuntimeError(f"cannot freeze traces; missing {missing}")
    if (
        select_normal_rate(state.get("normal_validation", [])) != state["normal_rate"]
        or select_overload_rate(
            state.get("overload_single_validation", []), state.get("overload_dual_validation", [])
        ) != state["overload_rate"]
        or len(state.get("verified_rtts_ms", [])) != 3
        or state.get("deadline_baseline_on_time_fraction", 0) < 0.99
        or any(len(state.get("readiness_seconds", {}).get(strategy, [])) != 5
               for strategy in ("S1", "S2"))
    ):
        raise RuntimeError("cannot freeze traces without passing calibration evidence")
    root = ROOT / "data" / "generated"
    manifests = []
    for duration in state["burst_durations_seconds"]:
        duration_label = str(duration).replace(".", "p")
        for seed in TRACE_SEEDS:
            trace_path = root / f"phase3-d{duration_label}-s{seed}.jsonl"
            manifest_path = trace_path.with_suffix(".manifest.json")
            config = TraceConfig(
                    seed=seed,
                    normal_rate=state["normal_rate"],
                    overload_rate=state["overload_rate"],
                    burst_duration_s=duration,
            )
            packets, proposed = generate_trace(config)
            with tempfile.TemporaryDirectory() as scratch:
                check_trace = Path(scratch) / trace_path.name
                check_manifest = Path(scratch) / manifest_path.name
                check_packets, check_proposed = generate_trace(config)
                manifest = write_trace(check_trace, check_manifest, check_packets, check_proposed)
                load_trace(check_trace, check_manifest)
                if trace_path.exists() or manifest_path.exists():
                    if trace_path.read_bytes() != check_trace.read_bytes() or (
                        manifest_path.read_bytes() != check_manifest.read_bytes()
                    ):
                        raise RuntimeError(f"refusing to overwrite frozen trace {trace_path}")
                else:
                    write_trace(trace_path, manifest_path, packets, proposed)
                if trace_path.read_bytes() != check_trace.read_bytes() or (
                    manifest_path.read_bytes() != check_manifest.read_bytes()
                ):
                    raise RuntimeError(f"trace did not reproduce: {trace_path}")
            manifests.append({"trace": str(trace_path), "manifest": str(manifest_path), **manifest})
    state["frozen_traces"] = manifests
    state["status"] = "accepted"


def write_svg_plot(
    runs: list[dict[str, Any]], metrics: tuple[tuple[str, str], ...], output: Path, title: str
) -> None:
    points = [run for run in runs if "offered_flow_rate" in run]
    if not points:
        return
    width, height = 800, 360
    left, right, top, bottom = 70, 30, 45, 55
    x_values = [float(run["offered_flow_rate"]) for run in points]
    y_values = [float(run.get(key, 0.0)) for run in points for key, _ in metrics]
    x_max = max(x_values) or 1.0
    y_min = min(y_values + [0.0]) * 1.1
    y_max = max(y_values + [1.0]) * 1.1

    def x(value: float) -> float:
        return left + value / x_max * (width - left - right)

    def y(value: float) -> float:
        return height - bottom - (value - y_min) / (y_max - y_min) * (height - top - bottom)

    colors = ("#2563eb", "#dc2626", "#16a34a", "#9333ea")
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<text x="{width / 2}" y="24" text-anchor="middle" font-family="sans-serif" font-size="16">{title}</text>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{height-bottom}" stroke="#333"/>',
        f'<line x1="{left}" y1="{height-bottom}" x2="{width-right}" y2="{height-bottom}" stroke="#333"/>',
        f'<text x="{width / 2}" y="{height-5}" text-anchor="middle" font-family="sans-serif" font-size="12">offered new flows/s</text>',
    ]
    for tick in range(6):
        rate = tick / 5 * x_max
        value = y_min + tick / 5 * (y_max - y_min)
        svg.append(f'<text x="{x(rate):.2f}" y="{height-bottom+13}" text-anchor="middle" '
                   f'font-family="sans-serif" font-size="10">{rate:.1f}</text>')
        svg.append(f'<text x="{left-5}" y="{y(value)+3:.2f}" text-anchor="end" '
                   f'font-family="sans-serif" font-size="10">{value:.1f}</text>')
    for index, (key, label) in enumerate(metrics):
        color = colors[index % len(colors)]
        for run in points:
            svg.append(
                f'<circle cx="{x(float(run["offered_flow_rate"])):.2f}" cy="{y(float(run.get(key, 0.0))):.2f}" r="3" fill="{color}"/>'
            )
        legend_x = left + index * 180
        svg.append(f'<circle cx="{legend_x}" cy="{height-32}" r="3" fill="{color}"/>')
        svg.append(
            f'<text x="{legend_x+8}" y="{height-28}" font-family="sans-serif" font-size="11">{label}</text>'
        )
    svg.append("</svg>\n")
    output.write_text("\n".join(svg), encoding="utf-8")


def write_calibration_doc(state: dict[str, Any]) -> None:
    runs = state.get("runs", [])
    if runs:
        write_svg_plot(
            runs,
            (
                ("nf1_cpu_percent_of_quota", "NF1 CPU % quota"),
                ("nf2_cpu_percent_of_quota", "NF2-A CPU % quota"),
                ("nf3_cpu_percent_of_quota", "NF3 CPU % quota"),
            ),
            ROOT / "docs" / "calibration_cpu.svg",
            "Calibration CPU by offered rate",
        )
        write_svg_plot(
            runs,
            (
                ("nf2_queue_growth", "NF2-A queue growth"),
                ("nf2_b_queue_growth", "NF2-B queue growth"),
            ),
            ROOT / "docs" / "calibration_queue.svg",
            "Calibration queue growth by offered rate",
        )
    normal_rate = state.get("normal_rate")
    overload_rate = state.get("overload_rate")
    normal_text = f"{normal_rate:g}" if normal_rate is not None else "unresolved"
    overload_text = f"{overload_rate:g}" if overload_rate is not None else "unresolved"
    lines = [
        "# Phase 3 Calibration",
        "",
        "This document is generated from measured calibration state. Missing fields are",
        "reported as unresolved; they are never replaced with illustrative values.",
        "",
        f"- Status: **{state.get('status', 'in_progress')}**",
        f"- Topology revision: `{state.get('topology_revision', 'unresolved')}`",
        f"- IDS work profile: `{state.get('work_profile', 'unresolved')}`",
        f"- Normal rate R: `{normal_text}` new flows/s",
        f"- Overload rate: `{overload_text}` new flows/s",
        f"- Burst durations: `{state.get('burst_durations_seconds', 'unresolved')}` seconds",
        f"- Packet deadline L: `{state.get('deadline_ms', 'unresolved')}` ms",
        f"- Verified RTTs: `{state.get('verified_rtts_ms', 'unresolved')}` ms",
        "",
        "## Trigger policy",
        "",
        "Scaling uses the reliable scheduled burst-start event with modeled detection delay",
        "zero. CPU samples establish overload but never trigger scaling.",
        "The receiver is neutral: NF3-A and NF3-B deliver directly over `net_receiver`,",
        "while the dedicated RTT probe traverses the shaped A–B gateway in both directions.",
        "",
        "## Raw evidence",
        "",
        f"The machine-readable state records {len(state.get('runs', []))} calibration runs.",
        "Each run links to its ignored raw result directory and immutable trace hash.",
        "",
    ]
    if runs:
        lines.extend(
            [
                "![Calibration CPU](calibration_cpu.svg)",
                "",
                "![Calibration queue growth](calibration_queue.svg)",
                "",
            ]
        )
    evidence = [
        run
        for key in ("normal_validation", "overload_single_validation", "overload_dual_validation")
        for run in state.get(key, [])
    ]
    if evidence:
        lines.extend([
            "## Capacity validation", "",
            "| Strategy | Seed | Flows/s | IDS A (% quota) | IDS B (% quota) | "
            "Final IDS A queue | Final IDS B queue | Replay p99 (ms) | Allowed delivery | Correct and on time |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for run in evidence:
            b_cpu = f"{run['nf2_b_cpu_percent_of_quota']:.2f}" if run["strategy"] == "S1" else "—"
            b_queue = f"{run['nf2_b_final_queue_mean']:.2f}" if run["strategy"] == "S1" else "—"
            on_time = run.get("on_time_fraction")
            on_time_text = f"{on_time:.2%}" if on_time is not None and run in (
                state.get("overload_single_validation", []) + state.get("overload_dual_validation", [])
            ) else "—"
            lines.append(
                f"| {run['strategy']} | {run['seed']} | {run['offered_flow_rate']:g} | "
                f"{run['nf2_cpu_percent_of_quota']:.2f} | {b_cpu} | "
                f"{run['nf2_final_queue_mean']:.2f} | {b_queue} | "
                f"{run['replay_p99_lateness_ns'] / 1_000_000:.2f} | "
                f"{run['allowed_delivery_fraction']:.2%} | {on_time_text} |"
            )
        lines.append("")
    if state.get("readiness_seconds"):
        lines.extend(["## Cold-start readiness", ""])
    for strategy, times in state.get("readiness_seconds", {}).items():
        lines.append(f"- {strategy} trigger-to-steering seconds: {', '.join(f'{t:.3f}' for t in times)}")
    if "deadline_baseline_on_time_fraction" in state:
        lines.extend([
            "", "## Deadline and RTT", "",
            f"Baseline correct and on time: {state['deadline_baseline_on_time_fraction']:.2%}.",
            f"RTT values are measured propagation floors at targets {state['target_rtts_ms']} ms.",
            f"S0 application gateway forwards across all baseline runs: "
            f"{state.get('neutral_s0_gateway_forwards', 'unresolved')}.",
        ])
    if state.get("frozen_traces"):
        lines.extend([
            "",
            f"Verified current frozen traces: {len(state['frozen_traces'])}.",
            "The manifest list in calibration state is authoritative; older generated trace",
            "files from superseded topology revisions are not Phase 4 inputs.",
        ])
    if state.get("superseded_state"):
        lines.extend([
            "",
            "## Superseded evidence",
            "",
            str(state["superseded_state"]["reason"]) + ".",
        ])
    (ROOT / "docs" / "calibration.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--stage",
        required=True,
        choices=("preflight", "rate", "overload", "readiness", "deadline", "freeze", "report", "all"),
    )
    parser.add_argument(
        "--state", type=Path, default=ROOT / "results" / "phase3-calibration" / "state.json"
    )
    parser.add_argument("--cpu-quota", type=float, default=0.5)
    parser.add_argument("--max-rate", type=float, default=512.0)
    parser.add_argument("--candidate-rate", type=float)
    parser.add_argument("--candidate-overload-factor", type=float)
    parser.add_argument("--work-profile", choices=("scan-1024", "scan-2048", "scan-4096", "scan-8192", "scan-16384"))
    parser.add_argument("--rtts", type=float, nargs=3, default=(0.5, 2.0, 5.0))
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    state = load_state(args.state)
    stages = (
        ("preflight", "rate", "deadline", "overload", "readiness", "freeze")
        if args.stage == "all"
        else (args.stage,)
    )
    summary_path = args.state.resolve()
    for stage in stages:
        if stage == "preflight":
            state["preflight"] = preflight()
        elif stage == "rate":
            rate_stage(args, state)
        elif stage == "overload":
            overload_stage(args, state)
        elif stage == "readiness":
            readiness_stage(args, state)
        elif stage == "deadline":
            deadline_stage(args, state)
        elif stage == "freeze":
            freeze_stage(args, state)
        save_state(summary_path, state)
        write_calibration_doc(state)
    print(
        json.dumps(
            {
                "status": state.get("status"),
                "work_profile": state.get("work_profile"),
                "normal_rate": state.get("normal_rate"),
                "overload_rate": state.get("overload_rate"),
                "burst_durations_seconds": state.get("burst_durations_seconds"),
                "deadline_ms": state.get("deadline_ms"),
                "run_count": len(state.get("runs", [])),
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"calibration failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise
