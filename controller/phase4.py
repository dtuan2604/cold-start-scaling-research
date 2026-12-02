"""Phase 4 matrix construction, single-trial orchestration, and run validation."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import shutil
import signal
import statistics
import subprocess
import tempfile
import threading
import time
from typing import Any, Iterable

from controller.resource_sampler import ResourceSampler
from controller.run_one import Phase2Controller, http_json
from traffic.replay import percentile
from traffic.trace import load_trace


MATRIX_SCHEMA_VERSION = 1
RUN_SCHEMA_VERSION = 1
MATRIX_SEED = 20261117
ASSIGNMENT_SEED = 20261115
OFFLOAD_FRACTION = 0.5
RTT_TARGETS_MS = (0.5, 2.0, 5.0)
EXPECTED_CALIBRATION_REVISION = 7
EXPECTED_TOPOLOGY = "neutral-receiver-v1"
CPU_QUOTA = 0.5
BASELINE_SERVICES = (
    "receiver",
    "link_gateway",
    "phase3_replay",
    "phase4_probe",
    "ingress_dispatcher",
    "ids_dispatcher",
    "nf1_a",
    "nf2_a",
    "nf3_a",
)
INFRASTRUCTURE_QUOTAS = {
    "receiver": None,
    "link_gateway": None,
    "phase3_replay": None,
    "phase4_probe": None,
    "ingress_dispatcher": None,
    "ids_dispatcher": None,
}
SERVICE_SIDES = {
    "receiver": "neutral",
    "link_gateway": "A+B",
    "phase3_replay": "A",
    "phase4_probe": "A",
    "ingress_dispatcher": "A",
    "ids_dispatcher": "A",
    "nf1_a": "A",
    "nf2_a": "A",
    "nf3_a": "A",
    "nf1_b": "B",
    "nf2_b": "B",
    "nf3_b": "B",
}
IMAGE_NAMES = (
    "sfc-receiver:phase1",
    "sfc-firewall:phase1",
    "sfc-ids:phase1",
    "sfc-monitor:phase1",
    "sfc-dispatcher:phase2",
    "sfc-link:phase2",
)


class Phase4Error(RuntimeError):
    """Raised for a Phase 4 preflight, orchestration, or validation failure."""


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        temporary = Path(handle.name)
    temporary.replace(path)


def append_jsonl(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", buffering=65536) as handle:
        handle.write(json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(command: list[str], *, cwd: Path, timeout: float = 120) -> str:
    result = subprocess.run(
        command, cwd=cwd, check=True, text=True, capture_output=True, timeout=timeout
    )
    return result.stdout.strip()


def source_identity(root: Path) -> dict[str, Any]:
    commit = _run(["git", "rev-parse", "HEAD"], cwd=root)
    status = _run(["git", "status", "--porcelain"], cwd=root)
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout.split(b"\0")
    digest = hashlib.sha256()
    count = 0
    for raw in sorted(item for item in listed if item):
        relative = raw.decode("utf-8")
        path = root / relative
        if not path.is_file():
            continue
        digest.update(relative.encode("utf-8") + b"\0")
        digest.update(path.read_bytes())
        count += 1
    diff = subprocess.run(
        ["git", "diff", "--binary", "HEAD"], cwd=root, check=True, capture_output=True
    ).stdout
    return {
        "git_commit": commit,
        "git_dirty": bool(status),
        "git_status": status.splitlines(),
        "git_diff_sha256": hashlib.sha256(diff).hexdigest(),
        "source_sha256": digest.hexdigest(),
        "source_file_count": count,
    }


def host_identity(root: Path) -> dict[str, Any]:
    docker = _run(["docker", "info", "--format", "{{json .}}"], cwd=root, timeout=30)
    compose = _run(["docker", "compose", "version", "--short"], cwd=root, timeout=30)
    usage = shutil.disk_usage(root)
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "docker_info": json.loads(docker),
        "compose_version": compose,
        "disk_total_bytes": usage.total,
        "disk_free_bytes": usage.free,
    }


def image_identities(root: Path) -> dict[str, str]:
    identities = {}
    for image in IMAGE_NAMES:
        identities[image] = _run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image], cwd=root
        )
    return identities


def load_accepted_calibration(path: Path) -> dict[str, Any]:
    state = json.loads(path.read_text(encoding="utf-8"))
    if state.get("status") != "accepted":
        raise Phase4Error("calibration state is not accepted")
    if state.get("calibration_state_revision") != EXPECTED_CALIBRATION_REVISION:
        raise Phase4Error("calibration revision is not 7")
    if state.get("topology_revision") != EXPECTED_TOPOLOGY:
        raise Phase4Error("calibration topology is not neutral-receiver-v1")
    if tuple(float(value) for value in state.get("target_rtts_ms", [])) != RTT_TARGETS_MS:
        raise Phase4Error("calibration RTT targets do not match the Phase 4 design")
    verified_rtts = [float(value) for value in state.get("verified_rtts_ms", [])]
    if len(verified_rtts) != len(RTT_TARGETS_MS) or any(value <= 0 for value in verified_rtts):
        raise Phase4Error("calibration must contain three positive verified RTT floors")
    traces = state.get("frozen_traces", [])
    if len(traces) != 20:
        raise Phase4Error(f"expected 20 authoritative traces, found {len(traces)}")
    observed: set[tuple[float, int]] = set()
    normalized = []
    for entry in traces:
        trace = Path(entry["trace"]).resolve()
        manifest_path = Path(entry["manifest"]).resolve()
        packets, manifest = load_trace(trace, manifest_path)
        if manifest["trace_sha256"] != entry["trace_sha256"]:
            raise Phase4Error(f"calibration trace hash changed: {trace}")
        duration = float(manifest["config"]["burst_duration_s"])
        seed = int(manifest["seed"])
        key = (duration, seed)
        if key in observed:
            raise Phase4Error(f"duplicate calibrated trace condition {key}")
        observed.add(key)
        normalized.append(
            {
                "trace": str(trace),
                "manifest": str(manifest_path),
                "trace_file": trace.name,
                "manifest_file": manifest_path.name,
                "trace_sha256": manifest["trace_sha256"],
                "manifest_sha256": sha256_file(manifest_path),
                "seed": seed,
                "burst_duration_s": duration,
                "packet_count": len(packets),
                "last_scheduled_offset_ns": int(manifest["last_scheduled_offset_ns"]),
                "config": manifest["config"],
                "expected": manifest["expected"],
            }
        )
    expected = {(duration, seed) for duration in (4.0, 8.0, 15.5, 31.0)
                for seed in (31001, 31002, 31003, 31004, 31005)}
    if observed != expected:
        raise Phase4Error("authoritative traces do not cover the frozen 4x5 design")
    return {
        "path": str(path.resolve()),
        "sha256": sha256_file(path),
        "revision": state["calibration_state_revision"],
        "topology": state["topology_revision"],
        "deadline_ms": int(state["deadline_ms"]),
        "normal_rate": float(state["normal_rate"]),
        "overload_rate": float(state["overload_rate"]),
        "work_profile": state["work_profile"],
        "target_rtts_ms": list(RTT_TARGETS_MS),
        "verified_rtts_ms": verified_rtts,
        "traces": sorted(normalized, key=lambda item: (item["burst_duration_s"], item["seed"])),
    }


def _label(value: float) -> str:
    return f"{value:g}".replace(".", "p")


def build_matrix(calibration: dict[str, Any], matrix_seed: int = MATRIX_SEED) -> list[dict[str, Any]]:
    rng = random.Random(matrix_seed)
    blocks = []
    for trace in calibration["traces"]:
        for rtt in RTT_TARGETS_MS:
            blocks.append({"trace": trace, "target_rtt_ms": rtt})
    rng.shuffle(blocks)
    conditions: list[dict[str, Any]] = []
    for block_order, block in enumerate(blocks, start=1):
        trace = block["trace"]
        rtt = block["target_rtt_ms"]
        block_id = (
            f"b{block_order:03d}-d{_label(trace['burst_duration_s'])}-"
            f"s{trace['seed']}-rtt{_label(rtt)}"
        )
        strategies = ["S0", "S1", "S2"]
        rng.shuffle(strategies)
        for strategy_order, strategy in enumerate(strategies, start=1):
            conditions.append(
                {
                    "condition_id": f"{block_id}-{strategy.lower()}",
                    "block_id": block_id,
                    "block_order": block_order,
                    "strategy_order": strategy_order,
                    "strategy": strategy,
                    "target_rtt_ms": rtt,
                    "one_way_delay_ms": rtt / 2,
                    "trace": trace,
                }
            )
    if len(conditions) != 180 or len({item["condition_id"] for item in conditions}) != 180:
        raise Phase4Error("matrix construction did not produce 180 unique conditions")
    return conditions


def matrix_manifest(
    *, matrix_id: str, calibration: dict[str, Any], source: dict[str, Any],
    host: dict[str, Any], images: dict[str, str], matrix_seed: int = MATRIX_SEED,
) -> dict[str, Any]:
    return {
        "schema_version": MATRIX_SCHEMA_VERSION,
        "matrix_id": matrix_id,
        "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "matrix_seed": matrix_seed,
        "assignment_seed": ASSIGNMENT_SEED,
        "offload_fraction": OFFLOAD_FRACTION,
        "cpu_quota": CPU_QUOTA,
        "rtt_targets_ms": list(RTT_TARGETS_MS),
        "calibration": calibration,
        "source": source,
        "host": host,
        "images": images,
        "conditions": build_matrix(calibration, matrix_seed),
    }


def initial_matrix_state(manifest: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "matrix_id": manifest["matrix_id"],
        "manifest_sha256": hashlib.sha256(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "pilot_status": "planned",
        "conditions": {
            item["condition_id"]: {"status": "planned", "attempts": []}
            for item in manifest["conditions"]
        },
    }


def _events_by_packet(paths: Iterable[Path], event: str) -> dict[int, list[dict[str, Any]]]:
    result: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for path in paths:
        for record in read_jsonl(path):
            if record.get("event") == event and record.get("packet_id") is not None:
                result[int(record["packet_id"])].append(record)
    return result


def validate_attempt(
    attempt_dir: Path, condition: dict[str, Any], deadline_ms: int
) -> dict[str, Any]:
    """Write a per-packet ledger and return instrumentation validity."""
    trace_path = Path(condition["trace"]["trace"])
    manifest_path = Path(condition["trace"]["manifest"])
    trace_packets, trace_manifest = load_trace(trace_path, manifest_path)
    trace_by_id = {packet.packet_id: packet for packet in trace_packets}
    replay = read_jsonl(attempt_dir / "replay.jsonl")
    sent = {
        int(record["packet_id"]): record
        for record in replay
        if record.get("event") == "packet_sent"
    }
    completed = next((record for record in replay if record.get("event") == "replay_completed"), {})
    nf1 = _events_by_packet((attempt_dir / "nf1_a.jsonl", attempt_dir / "nf1_b.jsonl"), "processing_completed")
    nf2 = _events_by_packet((attempt_dir / "nf2_a.jsonl", attempt_dir / "nf2_b.jsonl"), "processing_completed")
    nf3 = _events_by_packet((attempt_dir / "nf3_a.jsonl", attempt_dir / "nf3_b.jsonl"), "processing_completed")
    receiver = _events_by_packet((attempt_dir / "receiver.jsonl",), "packet_received")
    links = _events_by_packet((attempt_dir / "link_gateway.jsonl",), "packet_forwarded")
    ingress = _events_by_packet((attempt_dir / "dispatcher_ingress.jsonl",), "packet_forwarded")
    ids_dispatch = _events_by_packet((attempt_dir / "dispatcher_ids.jsonl",), "packet_forwarded")
    strategy = condition["strategy"]
    structural_errors: list[str] = []
    flow_paths: dict[str, str] = {}
    ledger: list[dict[str, Any]] = []
    for packet_id, trace_packet in trace_by_id.items():
        errors: list[str] = []
        send = sent.get(packet_id)
        one_nf1, one_nf2, one_nf3, one_receiver = (
            nf1.get(packet_id, []), nf2.get(packet_id, []), nf3.get(packet_id, []), receiver.get(packet_id, [])
        )
        dispatch_records = ids_dispatch.get(packet_id, []) if strategy == "S1" else ingress.get(packet_id, [])
        path = str(dispatch_records[-1].get("path", "A")) if dispatch_records else "A"
        previous = flow_paths.setdefault(trace_packet.flow_id, path)
        if previous != path:
            errors.append("flow_reassigned")
        expected_crossings = 0
        if path == "B" and strategy == "S1" and trace_packet.category != "BLOCKED":
            expected_crossings = 2
        elif path == "B" and strategy == "S2":
            expected_crossings = 1
        actual_crossings = len(links.get(packet_id, []))
        terminal_observed = bool(one_receiver or one_nf3)
        if trace_packet.category == "BLOCKED":
            terminal_observed = bool(one_nf1)
        # A packet legitimately lost before its terminal service can have fewer
        # crossings than its selected path. Extra crossings, or a completed
        # path with the wrong count, are instrumentation/routing failures.
        if actual_crossings > expected_crossings or (
            terminal_observed and actual_crossings != expected_crossings
        ):
            errors.append("wrong_crossing_count")
        expected_instances = {
            "nf1": "nf1_b" if strategy == "S2" and path == "B" else "nf1_a",
            "nf2": "nf2_b" if strategy in {"S1", "S2"} and path == "B" else "nf2_a",
            "nf3": "nf3_b" if strategy == "S2" and path == "B" else "nf3_a",
        }
        observed_by_nf = {"nf1": one_nf1, "nf2": one_nf2, "nf3": one_nf3}
        for nf_name, records in observed_by_nf.items():
            if len(records) > 1:
                errors.append(f"duplicate_{nf_name}_processing")
            if any(record.get("instance_id") != expected_instances[nf_name] for record in records):
                errors.append(f"wrong_{nf_name}_instance")
        expected_firewall_decision = "BLOCK" if trace_packet.category == "BLOCKED" else "ALLOW"
        if any(record.get("decision") != expected_firewall_decision for record in one_nf1):
            errors.append("firewall_decision_mismatch")
        for record in one_nf2:
            expected_signature = trace_packet.category == "SUSPICIOUS"
            if bool(record.get("signature_match")) != expected_signature:
                errors.append("ids_signature_mismatch")
        duplicate = len(one_receiver) > 1
        if duplicate:
            errors.append("duplicate_receiver_delivery")
        latency_ns: int | None = None
        outcome_correct = False
        if send is None:
            errors.append("missing_replay_send_record")
        elif trace_packet.category == "BLOCKED":
            decisions = [record for record in one_nf1 if record.get("decision") == "BLOCK"]
            outcome_correct = len(decisions) == 1 and not one_nf2 and not one_nf3 and not one_receiver
            if decisions:
                latency_ns = int(decisions[0]["processing_end_ns"]) - int(send["actual_send_ns"])
            if one_receiver:
                errors.append("blocked_packet_delivered")
        else:
            outcome_correct = bool(one_nf1 and one_nf2 and one_nf3 and len(one_receiver) == 1)
            if one_receiver:
                latency_ns = int(one_receiver[0]["receive_ns"]) - int(send["actual_send_ns"])
            if one_nf1 and one_nf2 and int(one_nf1[-1]["processing_end_ns"]) > int(one_nf2[0]["processing_start_ns"]):
                errors.append("nf1_nf2_order_violation")
            if one_nf2 and one_nf3 and int(one_nf2[-1]["processing_end_ns"]) > int(one_nf3[0]["processing_start_ns"]):
                errors.append("nf2_nf3_order_violation")
            if one_nf3 and one_receiver and int(one_nf3[-1]["processing_end_ns"]) > int(one_receiver[0]["receive_ns"]):
                errors.append("nf3_receiver_order_violation")
        if latency_ns is not None and latency_ns < 0:
            errors.append("negative_latency")
        on_time = outcome_correct and latency_ns is not None and latency_ns <= deadline_ms * 1_000_000
        ledger.append(
            {
                "packet_id": packet_id,
                "flow_id": trace_packet.flow_id,
                "flow_seq": trace_packet.flow_seq,
                "flow_birth_offset_ns": trace_packet.flow_birth_offset_ns,
                "scheduled_offset_ns": trace_packet.scheduled_offset_ns,
                "category": trace_packet.category,
                "birth_phase": trace_packet.birth_phase,
                "send_phase": trace_packet.send_phase,
                "expected_policy": "BLOCK" if trace_packet.category == "BLOCKED" else "ALLOW",
                "scheduled_send_ns": send.get("scheduled_send_ns") if send else None,
                "actual_send_ns": send.get("actual_send_ns") if send else None,
                "schedule_error_ns": send.get("schedule_error_ns") if send else None,
                "path": path,
                "expected_instances": expected_instances,
                "expected_crossings": expected_crossings,
                "observed_crossings": actual_crossings,
                "nf1_instances": [record.get("instance_id") for record in one_nf1],
                "nf2_instances": [record.get("instance_id") for record in one_nf2],
                "nf3_instances": [record.get("instance_id") for record in one_nf3],
                "receiver_count": len(one_receiver),
                "duplicate": duplicate,
                "latency_ns": latency_ns,
                "deadline_ms": deadline_ms,
                "correct": outcome_correct,
                "on_time": on_time,
                "structural_errors": errors,
            }
        )
        structural_errors.extend(f"packet {packet_id}: {error}" for error in errors)
    correctness_path = attempt_dir / "correctness.jsonl"
    with correctness_path.open("w", encoding="utf-8", buffering=65536) as handle:
        for record in ledger:
            handle.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")

    log_drop_errors = []
    gateway_drops = 0
    non_ids_queue_drops: Counter[str] = Counter()
    unexpected_processing_drops: Counter[str] = Counter()
    receiver_gateway_forwards = 0
    for path in attempt_dir.glob("*.jsonl"):
        if path.name in {"controller.jsonl", "resources.jsonl", "correctness.jsonl"}:
            continue
        for record in read_jsonl(path):
            if record.get("event") == "log_records_dropped" or record.get("log_records_dropped", 0):
                log_drop_errors.append(path.name)
            if path.name == "link_gateway.jsonl" and record.get("event") == "packet_dropped":
                gateway_drops += 1
            if (
                record.get("event") == "packet_forwarded"
                and path.name == "link_gateway.jsonl"
                and record.get("route_target") == "receiver"
            ):
                receiver_gateway_forwards += 1
            if record.get("event") == "packet_dropped":
                reason = record.get("reason")
                if reason == "queue_overflow" and path.name not in {"nf2_a.jsonl", "nf2_b.jsonl"}:
                    non_ids_queue_drops[path.name] += 1
                elif reason not in {"queue_overflow", "policy_block"}:
                    unexpected_processing_drops[path.name] += 1

    alert_events = []
    for path in (attempt_dir / "nf2_a.jsonl", attempt_dir / "nf2_b.jsonl"):
        alert_events.extend(
            record for record in read_jsonl(path)
            if record.get("event") == "ids_alert"
            and record.get("packet_id") in trace_by_id
        )
    expected_alert_packets = Counter(
        int(record["packet_id"])
        for records in nf2.values()
        for record in records
        if record.get("alert_emitted")
    )
    observed_alert_packets = Counter(int(record["packet_id"]) for record in alert_events)

    monitor_state_errors = []
    monitor_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for records in nf3.values():
        for record in records:
            monitor_groups[(str(record.get("instance_id")), str(record.get("flow_id")))].append(record)
    for key, records in monitor_groups.items():
        ordered = sorted(records, key=lambda item: int(item["processing_end_ns"]))
        expected_count = 0
        valid_counts = True
        for record in ordered:
            expected_count = 1 if record.get("state_created") else expected_count + 1
            if int(record.get("packet_count", -1)) != expected_count:
                valid_counts = False
                break
        if not valid_counts:
            monitor_state_errors.append(f"monitor_count_mismatch:{key[0]}:{key[1]}")

    resource_records = read_jsonl(attempt_dir / "resources.jsonl")
    resource_failures = [record for record in resource_records if record.get("event") == "resource_sample_failed"]
    samples_by_service: Counter[str] = Counter(
        str(record["service"])
        for record in resource_records
        if record.get("event") == "resource_sample"
    )
    expected_resource_services = set(BASELINE_SERVICES)
    if strategy == "S1":
        expected_resource_services.add("nf2_b")
    elif strategy == "S2":
        expected_resource_services.update(("nf1_b", "nf2_b", "nf3_b"))
    missing_resource_services = sorted(expected_resource_services - set(samples_by_service))
    cgroup_samples_by_service: Counter[str] = Counter()
    incomplete_resource_services = set()
    for record in resource_records:
        if record.get("event") != "resource_sample":
            continue
        is_cgroup_sample = bool(record.get(
            "cgroup_sample",
            record.get("cumulative_cpu_seconds") is not None
            or record.get("memory_peak_bytes") is not None,
        ))
        if not is_cgroup_sample:
            continue
        service = str(record["service"])
        cgroup_samples_by_service[service] += 1
        if record.get("cumulative_cpu_seconds") is None or record.get("memory_peak_bytes") is None:
            incomplete_resource_services.add(service)
    incomplete_resource_services = sorted(incomplete_resource_services)
    missing_cgroup_services = sorted(
        service for service in expected_resource_services
        if cgroup_samples_by_service[service] < 2
    )
    replay_valid = (
        completed.get("send_error_count") == 0
        and completed.get("sent_count") == trace_manifest["packet_count"]
        and completed.get("p99_lateness_ns", math.inf) <= 5_000_000
        and completed.get("within_10ms_fraction", 0) >= 0.99
    )
    fatal_error_names = {
        "flow_reassigned", "wrong_crossing_count", "duplicate_receiver_delivery",
        "missing_replay_send_record", "blocked_packet_delivered", "nf1_nf2_order_violation",
        "nf2_nf3_order_violation", "negative_latency", "duplicate_nf1_processing",
        "duplicate_nf2_processing", "duplicate_nf3_processing", "wrong_nf1_instance",
        "wrong_nf2_instance", "wrong_nf3_instance", "ids_signature_mismatch",
        "firewall_decision_mismatch", "nf3_receiver_order_violation",
    }
    fatal_structural = [
        error for error in structural_errors if error.rsplit(": ", 1)[-1] in fatal_error_names
    ]
    validation_errors = []
    if not replay_valid:
        validation_errors.append("replay_fidelity_failed")
    if log_drop_errors:
        validation_errors.append(f"log_records_dropped:{sorted(set(log_drop_errors))}")
    if gateway_drops:
        validation_errors.append(f"gateway_drops:{gateway_drops}")
    if receiver_gateway_forwards:
        validation_errors.append(f"receiver_gateway_forwards:{receiver_gateway_forwards}")
    if non_ids_queue_drops:
        validation_errors.append(f"non_ids_queue_drops:{dict(non_ids_queue_drops)}")
    if unexpected_processing_drops:
        validation_errors.append(
            f"unexpected_processing_drops:{dict(unexpected_processing_drops)}"
        )
    if observed_alert_packets != expected_alert_packets:
        validation_errors.append("ids_alert_records_mismatch")
    validation_errors.extend(monitor_state_errors[:100])
    if resource_failures:
        validation_errors.append(f"resource_sampling_failures:{len(resource_failures)}")
    if missing_resource_services:
        validation_errors.append(f"missing_resource_samples:{missing_resource_services}")
    if incomplete_resource_services:
        validation_errors.append(f"incomplete_resource_counters:{incomplete_resource_services}")
    if missing_cgroup_services:
        validation_errors.append(f"missing_cgroup_milestones:{missing_cgroup_services}")

    burst_event = next(
        (record for record in replay if record.get("event") == "control_event" and record.get("event_name") == "burst_start"),
        None,
    )
    successful_offloads = [
        record for record in ledger
        if record["path"] == "B" and record["correct"] and record["category"] != "BLOCKED"
    ]
    first_offload_receive_ns = min(
        (
            int(receiver[record["packet_id"]][0]["receive_ns"])
            for record in successful_offloads
            if receiver.get(record["packet_id"])
        ),
        default=None,
    )
    burst_actual_ns = int(burst_event["actual_mono_ns"]) if burst_event else None
    validation_errors.extend(fatal_structural[:100])
    summary = {
        "schema_version": 1,
        "valid": not validation_errors,
        "validation_errors": validation_errors,
        "structural_error_count": len(structural_errors),
        "offered_packets": len(trace_packets),
        "sent_packets": len(sent),
        "correct_packets": sum(record["correct"] for record in ledger),
        "on_time_packets": sum(record["on_time"] for record in ledger),
        "receiver_deliveries": sum(record["receiver_count"] for record in ledger),
        "replay": {
            "send_error_count": completed.get("send_error_count"),
            "p99_lateness_ns": completed.get("p99_lateness_ns"),
            "within_10ms_fraction": completed.get("within_10ms_fraction"),
        },
        "gateway_drops": gateway_drops,
        "receiver_gateway_forwards": receiver_gateway_forwards,
        "non_ids_queue_drops": dict(non_ids_queue_drops),
        "unexpected_processing_drops": dict(unexpected_processing_drops),
        "ids_alert_count": len(alert_events),
        "monitor_state_error_count": len(monitor_state_errors),
        "resource_sample_counts": dict(sorted(samples_by_service.items())),
        "cgroup_sample_counts": dict(sorted(cgroup_samples_by_service.items())),
        "first_successful_offload_receive_ns": first_offload_receive_ns,
        "first_successful_offload_delay_ns": (
            first_offload_receive_ns - burst_actual_ns
            if first_offload_receive_ns is not None and burst_actual_ns is not None else None
        ),
        "log_drop_files": sorted(set(log_drop_errors)),
    }
    atomic_json(attempt_dir / "validation.json", summary)
    return summary


def artifact_hashes(directory: Path) -> dict[str, str]:
    result = {}
    excluded = {"artifacts.sha256", "COMPLETE", "INVALID"}
    for path in sorted(item for item in directory.iterdir() if item.is_file() and item.name not in excluded):
        result[path.name] = sha256_file(path)
    with (directory / "artifacts.sha256").open("w", encoding="utf-8") as handle:
        for name, digest in result.items():
            handle.write(f"{digest}  {name}\n")
    return result


@dataclass(slots=True)
class TrialResult:
    status: str
    attempt_dir: Path
    validation: dict[str, Any]


class Phase4Trial:
    """Run one immutable Phase 4 condition attempt."""

    def __init__(
        self,
        *,
        root: Path,
        condition: dict[str, Any],
        calibration: dict[str, Any],
        attempt_dir: Path,
        attempt: int,
        matrix_id: str,
        source: dict[str, Any],
        images: dict[str, str],
    ) -> None:
        self.root = root
        self.condition = condition
        self.calibration = calibration
        self.attempt_dir = attempt_dir.resolve()
        self.attempt = attempt
        self.matrix_id = matrix_id
        self.source = source
        self.images = images
        trace_path = Path(condition["trace"]["trace"])
        manifest_path = Path(condition["trace"]["manifest"])
        _packets, current_manifest = load_trace(trace_path, manifest_path)
        if current_manifest["trace_sha256"] != condition["trace"]["trace_sha256"]:
            raise Phase4Error("trace bytes changed after matrix preparation")
        if sha256_file(manifest_path) != condition["trace"]["manifest_sha256"]:
            raise Phase4Error("trace manifest changed after matrix preparation")
        self.attempt_dir.mkdir(parents=True, exist_ok=False)
        self.attempt_dir.chmod(0o777)
        run_id = f"{condition['condition_id']}-a{attempt:02d}"
        self.controller = Phase2Controller(
            root=root,
            strategy=condition["strategy"],
            run_id=run_id,
            results_dir=self.attempt_dir,
            delay_ms=condition["one_way_delay_ms"],
            seed=ASSIGNMENT_SEED,
            fraction=OFFLOAD_FRACTION,
        )
        self.controller.env.update(
            {
                "TRACE_DIR": str(trace_path.parent),
                "TRACE_FILE_NAME": trace_path.name,
                "TRACE_MANIFEST_NAME": manifest_path.name,
                "CPU_WORK_PROFILE": calibration["work_profile"],
                "NF_CPU_LIMIT": str(CPU_QUOTA),
                "CALIBRATION_PROBE_ROUTES": (
                    ',"rtt_echo":{"endpoint":"rtt_probe_b:19000","side":"B"}'
                    ',"rtt_source":{"endpoint":"phase3_replay:19000","side":"A"}'
                ),
            }
        )
        if condition["strategy"] == "S1":
            self.controller.env.update(
                {
                    "NF2_B_UPSTREAM_SERVICE": "ids_dispatcher",
                    "NF2_B_NEXT_SERVICE": "link_gateway:9001",
                    "NF2_B_NEXT_SERVICE_NAME": "nf3_a",
                }
            )
        self.profiles = ("--profile", "phase3", "--profile", "phase4", "--profile", "replicas")
        self.sampler: ResourceSampler | None = None
        self._interrupted = threading.Event()

    def _record(self, event: str, **fields: Any) -> None:
        self.controller.record(event, **fields)

    def _container_ids(self, services: Iterable[str]) -> dict[str, str]:
        return {
            service: value
            for service in services
            if (value := self.controller.container_id(service))
        }

    def _clock_domains(self, services: Iterable[str]) -> dict[str, str]:
        values = {}
        for service in services:
            if not self.controller.container_id(service):
                continue
            values[service] = self.controller.compose(
                *self.profiles,
                "exec", "-T", service, "python", "-c",
                "import os; print(open('/proc/sys/kernel/random/boot_id').read().strip(), "
                "os.readlink('/proc/self/ns/time'))",
            ).stdout.strip()
        if not values or len(set(values.values())) != 1:
            raise Phase4Error(f"container clock domains differ: {values}")
        return values

    def _measure_rtt(self) -> dict[str, Any]:
        samples = json.loads(
            self.controller.compose(
                *self.profiles, "exec", "-T", "phase3_replay", "python", "-m",
                "traffic.rtt_probe", "measure",
            ).stdout
        )
        values_ms = [value / 1_000_000 for value in samples]
        if len(samples) != 20 or any(value <= 0 for value in samples):
            raise Phase4Error("RTT probe did not return 20 positive samples")
        calibrated_floor_ms: float | None = None
        verified = self.calibration.get("verified_rtts_ms")
        targets = self.calibration.get("target_rtts_ms")
        if verified and targets:
            calibrated_floor_ms = float(verified[list(targets).index(self.condition["target_rtt_ms"])])
        floor_ms = min(values_ms)
        tolerance_ms = max(2.0, float(self.condition["target_rtt_ms"]) / 2)
        result = {
            "target_rtt_ms": self.condition["target_rtt_ms"],
            "one_way_delay_ms": self.condition["one_way_delay_ms"],
            "samples_ns": samples,
            "floor_ms": floor_ms,
            "median_ms": statistics.median(values_ms),
            "p95_ms": percentile(samples, 0.95) / 1_000_000,
            "calibrated_floor_ms": calibrated_floor_ms,
            "floor_drift_ms": floor_ms - calibrated_floor_ms if calibrated_floor_ms is not None else None,
            "floor_tolerance_ms": tolerance_ms if calibrated_floor_ms is not None else None,
        }
        atomic_json(self.attempt_dir / "rtt_probe.json", result)
        self._record("rtt_measured", **{key: value for key, value in result.items() if key != "samples_ns"})
        if calibrated_floor_ms is not None and abs(floor_ms - calibrated_floor_ms) > tolerance_ms:
            raise Phase4Error(
                f"measured RTT floor {floor_ms:.3f} ms drifted beyond "
                f"{tolerance_ms:.3f} ms from calibrated {calibrated_floor_ms:.3f} ms"
            )
        return result

    def _health(self, service: str) -> dict[str, Any]:
        output = self.controller.compose(
            *self.profiles, "exec", "-T", service, "python", "-c",
            "import json,urllib.request; print(json.dumps(json.load("
            "urllib.request.urlopen('http://127.0.0.1:8081/healthz',timeout=2))))",
        ).stdout
        return json.loads(output)

    def _drain(self, services: tuple[str, ...], timeout: float = 30) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        consecutive = 0
        last: dict[str, Any] = {}
        while time.monotonic() < deadline:
            if self._interrupted.is_set():
                raise KeyboardInterrupt
            last = {service: self._health(service) for service in services}
            depths = []
            for health in last.values():
                depths.append(int(health.get("processing_queue_depth", health.get("queue_depth", 0))))
                depths.append(int(health.get("log_queue_depth", 0)))
            consecutive = consecutive + 1 if all(value == 0 for value in depths) else 0
            if consecutive >= 3:
                self._record("drain_complete", health=last)
                return last
            time.sleep(0.25)
        raise Phase4Error(f"queues did not drain within {timeout}s: {last}")

    def _container_metadata(self, services: tuple[str, ...]) -> dict[str, Any]:
        metadata = {}
        for service in services:
            container_id = self.controller.container_id(service)
            if not container_id:
                continue
            inspected = json.loads(
                _run(["docker", "inspect", container_id], cwd=self.root, timeout=10)
            )[0]
            metadata[service] = {
                "container_id": container_id,
                "image_id": inspected["Image"],
                "networks": sorted(inspected["NetworkSettings"]["Networks"]),
                "nano_cpus": inspected["HostConfig"].get("NanoCpus"),
                "created": inspected.get("Created"),
                "started_at": inspected["State"].get("StartedAt"),
            }
        atomic_json(self.attempt_dir / "container_metadata.json", metadata)
        return metadata

    def _assert_topology(self, services: tuple[str, ...], name: str) -> dict[str, Any]:
        snapshot = self.controller.topology_snapshot(services)
        errors = []
        for service, item in snapshot.items():
            networks = item["networks"]
            expected_count = 2 if service in {"link_gateway", "nf3_a", "nf3_b"} else 1
            if not item.get("container_id"):
                errors.append(f"{service}:missing_container")
                continue
            if len(networks) != expected_count:
                errors.append(f"{service}:network_count={len(networks)} expected={expected_count}")
            neutral = [network for network in networks if network.endswith("_net_receiver")]
            if service in {"receiver", "nf3_a", "nf3_b"}:
                if len(neutral) != 1:
                    errors.append(f"{service}:neutral_attachment_count={len(neutral)}")
            elif neutral:
                errors.append(f"{service}:unexpected_neutral_attachment")
        atomic_json(self.attempt_dir / f"topology_{name}.json", snapshot)
        self._record("topology_validated", snapshot=name, errors=errors)
        if errors:
            raise Phase4Error(f"invalid {name} topology: {errors}")
        return snapshot

    def _run_manifest(self) -> dict[str, Any]:
        return {
            "schema_version": RUN_SCHEMA_VERSION,
            "matrix_id": self.matrix_id,
            "condition_id": self.condition["condition_id"],
            "attempt": self.attempt,
            "run_id": self.controller.run_id,
            "strategy": self.condition["strategy"],
            "block_id": self.condition["block_id"],
            "target_rtt_ms": self.condition["target_rtt_ms"],
            "one_way_delay_ms": self.condition["one_way_delay_ms"],
            "trace": self.condition["trace"],
            "calibration": {
                key: self.calibration[key]
                for key in (
                    "path", "sha256", "revision", "topology", "deadline_ms",
                    "normal_rate", "overload_rate", "work_profile", "target_rtts_ms",
                    "verified_rtts_ms",
                )
                if key in self.calibration
            },
            "assignment_seed": ASSIGNMENT_SEED,
            "offload_fraction": OFFLOAD_FRACTION,
            "nf_cpu_quota": CPU_QUOTA,
            "trigger_policy": "scheduled_ideal",
            "modeled_detection_delay_ns": 0,
            "observation_window": "replay_start_to_drain_complete_teardown_excluded",
            "source": self.source,
            "images": self.images,
            "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    def run(self) -> TrialResult:
        atomic_json(self.attempt_dir / "manifest.json", self._run_manifest())
        atomic_json(self.attempt_dir / "run_state.json", {"status": "running"})
        previous_handlers: dict[int, Any] = {}

        def interrupt(_signum: int, _frame: Any) -> None:
            self._interrupted.set()
            raise KeyboardInterrupt

        for signum in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[signum] = signal.signal(signum, interrupt)
        services = BASELINE_SERVICES
        replicas: tuple[str, ...] = ()
        validation: dict[str, Any] = {"valid": False, "validation_errors": ["not_completed"]}
        try:
            self._record("reset_started")
            self.controller.compose(*self.profiles, "down", "--volumes", "--remove-orphans", check=False)
            self._record("baseline_start_command", services=list(services))
            self.controller.compose(*self.profiles, "up", "-d", *services, "rtt_probe_b")
            self.controller.wait_services(services + ("rtt_probe_b",), timeout=45)
            absent = {name: self.controller.container_id(name) for name in ("nf1_b", "nf2_b", "nf3_b")}
            if any(absent.values()):
                raise Phase4Error(f"replica present at baseline: {absent}")
            self._assert_topology(services + ("rtt_probe_b",), "baseline")
            baseline_clocks = self._clock_domains(services)
            self._record("baseline_ready", clock_domains=baseline_clocks)
            rtt = self._measure_rtt()
            self.controller.policy("ingress", enabled=False, suffix="initial")
            self.controller.policy("ids", enabled=False, suffix="initial")

            containers = self._container_ids(services)
            self.sampler = ResourceSampler(
                containers,
                self.attempt_dir / "resources.jsonl",
                cpu_quota=CPU_QUOTA,
                service_cpu_quotas=INFRASTRUCTURE_QUOTAS,
                service_sides=SERVICE_SIDES,
                periodic_cgroup_metrics=False,
                interval_s=1.0,
            )
            self.sampler.start()
            self.sampler.sample_once()
            self._record("observation_started")
            http_json(f"{self.controller.sender_url}/start", {})
            self._record("replay_start_requested")
            self.controller.wait_sender_event("replay_started", timeout=10)
            self.controller.wait_sender_event("burst_start", timeout=30)
            self._record("burst_trigger")

            strategy = self.condition["strategy"]
            if strategy == "S1":
                replicas = ("nf2_b",)
            elif strategy == "S2":
                replicas = ("nf1_b", "nf2_b", "nf3_b")
            if replicas:
                self._record("replica_start_command", replicas=list(replicas))
                self.controller.compose(*self.profiles, "up", "-d", *replicas)
                replica_ids = self._container_ids(replicas)
                self.sampler.add_containers(replica_ids, service_sides=SERVICE_SIDES)
                self.sampler.sample_once(services=replicas)
                self.controller.wait_services(replicas, timeout=45)
                clocks = self._clock_domains(services + replicas)
                self._record("replicas_health_ready", replicas=list(replicas), clock_domains=clocks)
                # The finite RTT echo exits after the 21 pre-run probes; its B-side
                # attachment is already proven in the baseline snapshot.
                self._assert_topology(services + replicas, "scaled")
                target = "nf2_b" if strategy == "S1" else "nf1_b"
                base = 9_100_000 if strategy == "S1" else 9_200_000
                for packet_id in range(base, base + 5):
                    http_json("http://127.0.0.1:18203/probe", {"packet_id": packet_id, "route_target": target})
                    self._record("functional_probe_sent", packet_id=packet_id, target=target)
                    self.controller.wait_receiver_packet(packet_id, timeout=10)
                if strategy == "S1":
                    self.controller.policy("ids", enabled=True, suffix="enable")
                else:
                    self.controller.policy("ingress", enabled=True, suffix="enable")
            self._record("steering_enabled")
            remaining = max(
                60.0,
                self.condition["trace"]["last_scheduled_offset_ns"] / 1_000_000_000 + 30,
            )
            self.controller.wait_sender_event("run_complete", timeout=remaining)
            self._record("replay_complete")
            if strategy == "S1":
                self.controller.policy("ids", enabled=False, suffix="disable")
            elif strategy == "S2":
                self.controller.policy("ingress", enabled=False, suffix="disable")
            drain_services = ("ingress_dispatcher", "ids_dispatcher", "nf1_a", "nf2_a", "nf3_a") + replicas
            drain = self._drain(drain_services)
            self.sampler.sample_once()
            self._record("observation_ended", drain=drain)
            metadata = self._container_metadata(services + replicas)
            summary = {
                "schema_version": 1,
                "run_id": self.controller.run_id,
                "condition_id": self.condition["condition_id"],
                "strategy": strategy,
                "rtt": rtt,
                "milestones": self.controller.milestones,
                "container_services": sorted(metadata),
            }
            atomic_json(self.attempt_dir / "summary.json", summary)
        except KeyboardInterrupt:
            atomic_json(self.attempt_dir / "run_state.json", {"status": "interrupted"})
            self._record("run_interrupted")
            raise
        except Exception as exc:
            atomic_json(
                self.attempt_dir / "run_state.json",
                {"status": "failed", "error_type": type(exc).__name__, "error": str(exc)},
            )
            self._record("run_failed", error_type=type(exc).__name__, error=str(exc))
            raise
        finally:
            if self.sampler is not None:
                try:
                    self.sampler.stop()
                except Exception as exc:
                    self._record("resource_sampler_stop_failed", error=str(exc))
            self._record("cleanup_started")
            self.controller.compose(*self.profiles, "down", "--volumes", "--remove-orphans", check=False)
            self._record("cleanup_complete")
            for signum, handler in previous_handlers.items():
                signal.signal(signum, handler)

        validation = validate_attempt(
            self.attempt_dir, self.condition, int(self.calibration["deadline_ms"])
        )
        status = "complete" if validation["valid"] else "invalid"
        atomic_json(
            self.attempt_dir / "run_state.json",
            {"status": status, "validated": True},
        )
        marker = self.attempt_dir / ("COMPLETE" if validation["valid"] else "INVALID")
        marker.write_text(status + "\n", encoding="utf-8")
        artifact_hashes(self.attempt_dir)
        return TrialResult(status=status, attempt_dir=self.attempt_dir, validation=validation)
